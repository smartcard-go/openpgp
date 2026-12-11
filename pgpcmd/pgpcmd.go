// Package pgpcmd provides vendor-neutral Cobra subcommands for any standard
// OpenPGP Smart Card 3.4 over PC/SC CCID or NFC.
//
// Both the standalone openpgp CLI and vendor-specific CLIs (such as yubikey openpgp)
// mount [Commands] with their own transport selection, prompting, and optional
// [Hooks.ExtraInfoRows] extensions.
package pgpcmd

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/clikit/termio"
	"github.com/smartcard-go/openpgp"
	"github.com/spf13/cobra"
)

// Hooks wires smartcard transport setup, prompting, and optional vendor rows into [Commands].
type Hooks struct {
	// DeviceLabel names the target device in prompts and status output (default "OpenPGP card").
	DeviceLabel string

	// Environment variable names consulted before prompting for secrets.
	PINEnvVar       string // default "OPENPGP_PIN"
	NewPINEnvVar    string // default "OPENPGP_NEW_PIN"
	AdminPINEnvVar  string // default "OPENPGP_ADMIN_PIN"
	NewAdminEnvVar  string // default "OPENPGP_NEW_ADMIN_PIN"
	ResetCodeEnvVar string // default "OPENPGP_RESET_CODE"

	Secret    func(envVar, prompt string) ([]byte, error)
	NewSecret func(envVar, prompt string) ([]byte, error)
	Confirm   func(force bool, prompt string) error

	// WithCard connects to the selected card, selects the OpenPGP applet, and calls fn.
	WithCard func(ctx context.Context, fn func(*openpgp.Card) error) error

	// ExtraInfoRows optionally appends vendor-specific rows (e.g. firmware version,
	// touch policies) to `info` output before flushing.
	ExtraInfoRows func(ctx context.Context, c *openpgp.Card, info *openpgp.Info, s *sheet.Sheet) error
}

func (h Hooks) normalize() Hooks {
	if h.DeviceLabel == "" {
		h.DeviceLabel = "OpenPGP card"
	}
	if h.PINEnvVar == "" {
		h.PINEnvVar = "OPENPGP_PIN"
	}
	if h.NewPINEnvVar == "" {
		h.NewPINEnvVar = "OPENPGP_NEW_PIN"
	}
	if h.AdminPINEnvVar == "" {
		h.AdminPINEnvVar = "OPENPGP_ADMIN_PIN"
	}
	if h.NewAdminEnvVar == "" {
		h.NewAdminEnvVar = "OPENPGP_NEW_ADMIN_PIN"
	}
	if h.ResetCodeEnvVar == "" {
		h.ResetCodeEnvVar = "OPENPGP_RESET_CODE"
	}
	return h
}

// CompleteSlots completes OpenPGP key slot names (sig, dec, aut).
var CompleteSlots = cobrax.CompleteStatic(
	"sig\tSignature key slot",
	"dec\tDecryption key slot",
	"aut\tAuthentication key slot",
)

// CompleteAlgorithms completes OpenPGP Smart Card 3.4 key algorithms.
var CompleteAlgorithms = cobrax.CompleteStatic(
	"rsa2048\tRSA 2048-bit",
	"rsa3072\tRSA 3072-bit",
	"rsa4096\tRSA 4096-bit",
	"nistp256\tNIST P-256 (ECDSA/ECDH)",
	"nistp384\tNIST P-384 (ECDSA/ECDH)",
	"nistp521\tNIST P-521 (ECDSA/ECDH)",
	"ed25519\tEd25519 (EdDSA)",
	"cv25519\tCurve25519 (ECDH)",
)

var (
	completePINTypes = cobrax.CompleteStatic(
		"user\tUser PIN (PW1)",
		"admin\tAdmin PIN (PW3)",
	)
	completeOnOff = cobrax.CompleteStatic(
		"on\tRequire PIN before every signature",
		"off\tCache PIN for the session",
	)
)

func oneArg(fn cobrax.CompletionFunc) cobrax.CompletionFunc {
	return cobrax.CompleteArgs(func() ([]string, cobra.ShellCompDirective) {
		return fn(nil, nil, "")
	})
}

// Commands returns the complete set of vendor-neutral OpenPGP Smart Card 3.4 subcommands.
func Commands(h Hooks) []*cobra.Command {
	h = h.normalize()
	return []*cobra.Command{
		infoCmd(h),
		cardholderCmd(h),
		keysCmd(h),
		pinCmd(h),
		resetCmd(h),
	}
}

// Examples returns CLI usage examples keyed by subcommand path relative to
// keyPrefix ("" for standalone openpgp or "openpgp" under yubikey).
func Examples(keyPrefix, bin string) map[string]string {
	k := func(sub string) string {
		if keyPrefix == "" {
			return sub
		}
		return keyPrefix + " " + sub
	}
	return map[string]string{
		k("info"):               bin + " info",
		k("cardholder set-name"): bin + " cardholder set-name \"Doe<<Jane\"",
		k("cardholder set-url"):  bin + " cardholder set-url https://example.com/key.asc",
		k("keys generate"):      bin + " keys generate sig --algorithm ed25519 --out sig.pub",
		k("keys export"):        bin + " keys export sig --out sig.pub",
		k("pin verify"):         bin + " pin verify user",
		k("pin change"):         bin + " pin change user",
		k("pin unblock"):        bin + " pin unblock",
		k("pin set-reset-code"): bin + " pin set-reset-code",
		k("pin force-sig"):      bin + " pin force-sig on",
		k("reset"):              bin + " reset",
	}
}

func infoCmd(h Hooks) *cobra.Command {
	return &cobra.Command{
		Use:   "info",
		Short: "show OpenPGP card version, cardholder, PIN retries, and key slots",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return h.WithCard(cmd.Context(), func(c *openpgp.Card) error {
				info, err := c.Info(cmd.Context())
				if err != nil {
					return err
				}
				s := sheet.New(cmd.OutOrStdout())
				if info.OpenPGPVersion != "" {
					s.Row("OpenPGP version", info.OpenPGPVersion)
				}
				if info.ManufacturerID != 0 {
					s.Row("Manufacturer", fmt.Sprintf("0x%04X", info.ManufacturerID))
				}
				if info.Serial != 0 {
					s.Row("Serial", strconv.FormatUint(uint64(info.Serial), 10))
				}
				if info.CardholderName != "" {
					s.Row("Cardholder", info.CardholderName)
				}
				if info.PublicKeyURL != "" {
					s.Row("Public key URL", info.PublicKeyURL)
				}
				s.Row("PIN retries", fmt.Sprintf("user=%d, reset=%d, admin=%d", info.PINRetries, info.ResetCodeRetries, info.AdminPINRetries))
				s.Row("Force signature PIN", strconv.FormatBool(info.ForceSig))
				s.Row("Signature counter", strconv.FormatUint(uint64(info.SignatureCount), 10))
				for _, sl := range []openpgp.KeySlot{openpgp.SlotSignature, openpgp.SlotDecryption, openpgp.SlotAuthentication} {
					alg := string(info.Algorithms[sl])
					if alg == "" {
						alg = "-"
					}
					fp := ""
					if b := info.Fingerprints[sl]; len(b) > 0 {
						fp = "  " + strings.ToUpper(hex.EncodeToString(b))
					}
					s.Row("Slot "+sl.String(), alg+fp)
				}
				if h.ExtraInfoRows != nil {
					if err := h.ExtraInfoRows(cmd.Context(), c, info, s); err != nil {
						return err
					}
				}
				return s.Flush()
			})
		},
	}
}

func cardholderCmd(h Hooks) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cardholder",
		Short: "update cardholder name or public key URL",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "set-name <NAME>",
		Short: "set cardholder name (e.g. 'Last<<First')",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			adminPIN, err := h.Secret(h.AdminPINEnvVar, "OpenPGP Admin PIN: ")
			if err != nil {
				return err
			}
			defer clear(adminPIN)
			return h.WithCard(cmd.Context(), func(c *openpgp.Card) error {
				if err := c.VerifyPIN(cmd.Context(), openpgp.PW3Admin, adminPIN); err != nil {
					return err
				}
				if err := c.SetCardholderName(cmd.Context(), args[0]); err != nil {
					return err
				}
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "cardholder name set to %q\n", args[0])
				return err
			})
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "set-url <URL>",
		Short: "set public key URL",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			adminPIN, err := h.Secret(h.AdminPINEnvVar, "OpenPGP Admin PIN: ")
			if err != nil {
				return err
			}
			defer clear(adminPIN)
			return h.WithCard(cmd.Context(), func(c *openpgp.Card) error {
				if err := c.VerifyPIN(cmd.Context(), openpgp.PW3Admin, adminPIN); err != nil {
					return err
				}
				if err := c.SetPublicKeyURL(cmd.Context(), args[0]); err != nil {
					return err
				}
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "public key URL set to %s\n", args[0])
				return err
			})
		},
	})
	return cmd
}

func keysCmd(h Hooks) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "keys",
		Short: "generate or export OpenPGP card keys",
	}
	var algName, outPath string
	genCmd := &cobra.Command{
		Use:               "generate <sig|dec|aut>",
		Short:             "generate a new key pair on the card",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: oneArg(CompleteSlots),
		RunE: func(cmd *cobra.Command, args []string) error {
			slot, err := openpgp.ParseKeySlot(args[0])
			if err != nil {
				return clierr.Usage("%v", err)
			}
			var alg openpgp.Algorithm
			if algName != "" {
				alg, err = openpgp.ParseAlgorithm(algName)
				if err != nil {
					return clierr.Usage("%v", err)
				}
			}
			adminPIN, err := h.Secret(h.AdminPINEnvVar, "OpenPGP Admin PIN: ")
			if err != nil {
				return err
			}
			defer clear(adminPIN)

			return h.WithCard(cmd.Context(), func(c *openpgp.Card) error {
				if err := c.VerifyPIN(cmd.Context(), openpgp.PW3Admin, adminPIN); err != nil {
					return err
				}
				if alg != "" {
					if err := c.SetAlgorithm(cmd.Context(), slot, alg); err != nil {
						return err
					}
				}
				pub, err := c.GenerateKey(cmd.Context(), slot)
				if err != nil {
					return err
				}
				return writePubKeyPEM(cmd.OutOrStdout(), outPath, pub)
			})
		},
	}
	genCmd.Flags().StringVarP(&algName, "algorithm", "a", "", "key algorithm (rsa2048, rsa3072, rsa4096, nistp256, nistp384, nistp521, ed25519, cv25519)")
	genCmd.Flags().StringVarP(&outPath, "out", "o", "", "write PEM public key to file")
	cobrax.RegisterFlagCompletions(genCmd, map[string]cobra.CompletionFunc{
		"algorithm": CompleteAlgorithms,
		"out":       cobrax.CompleteFileExts("pem", "pub"),
	})

	var exportOut string
	exportCmd := &cobra.Command{
		Use:               "export <sig|dec|aut>",
		Aliases:           []string{"public"},
		Short:             "export the public key from a slot as PEM",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: oneArg(CompleteSlots),
		RunE: func(cmd *cobra.Command, args []string) error {
			slot, err := openpgp.ParseKeySlot(args[0])
			if err != nil {
				return clierr.Usage("%v", err)
			}
			return h.WithCard(cmd.Context(), func(c *openpgp.Card) error {
				pub, err := c.PublicKey(cmd.Context(), slot)
				if err != nil {
					return err
				}
				return writePubKeyPEM(cmd.OutOrStdout(), exportOut, pub)
			})
		},
	}
	exportCmd.Flags().StringVarP(&exportOut, "out", "o", "", "write PEM public key to file")
	cobrax.RegisterFlagCompletions(exportCmd, map[string]cobra.CompletionFunc{
		"out": cobrax.CompleteFileExts("pem", "pub"),
	})

	cmd.AddCommand(genCmd, exportCmd)
	return cmd
}

func pinCmd(h Hooks) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "pin",
		Aliases: []string{"access"},
		Short:   "verify or change PINs, unblock User PIN, set reset code, or toggle force-sig",
	}
	cmd.AddCommand(&cobra.Command{
		Use:               "verify <user|admin>",
		Short:             "verify User PIN (PW1) or Admin PIN (PW3)",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: oneArg(completePINTypes),
		RunE: func(cmd *cobra.Command, args []string) error {
			pw, envVar, _, label, err := parsePINTypeArg(h, args[0])
			if err != nil {
				return err
			}
			pin, err := h.Secret(envVar, label+": ")
			if err != nil {
				return err
			}
			defer clear(pin)
			return h.WithCard(cmd.Context(), func(c *openpgp.Card) error {
				if err := c.VerifyPIN(cmd.Context(), pw, pin); err != nil {
					return err
				}
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "%s verified\n", label)
				return err
			})
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:               "change <user|admin>",
		Short:             "change User PIN (PW1) or Admin PIN (PW3)",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: oneArg(completePINTypes),
		RunE: func(cmd *cobra.Command, args []string) error {
			pw, curEnv, newEnv, label, err := parsePINTypeArg(h, args[0])
			if err != nil {
				return err
			}
			cur, err := h.Secret(curEnv, "Current "+label+": ")
			if err != nil {
				return err
			}
			defer clear(cur)
			next, err := h.NewSecret(newEnv, "New "+label+": ")
			if err != nil {
				return err
			}
			defer clear(next)
			return h.WithCard(cmd.Context(), func(c *openpgp.Card) error {
				if err := c.ChangePIN(cmd.Context(), pw, cur, next); err != nil {
					return err
				}
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "%s changed\n", label)
				return err
			})
		},
	})

	var useResetCode bool
	unblockCmd := &cobra.Command{
		Use:   "unblock",
		Short: "unblock and reset User PIN (PW1) using Admin PIN (PW3) or Reset Code",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if useResetCode {
				rc, err := h.Secret(h.ResetCodeEnvVar, "OpenPGP Reset Code: ")
				if err != nil {
					return err
				}
				defer clear(rc)
				newPIN, err := h.NewSecret(h.NewPINEnvVar, "New User PIN: ")
				if err != nil {
					return err
				}
				defer clear(newPIN)
				return h.WithCard(cmd.Context(), func(c *openpgp.Card) error {
					if err := c.ResetRetryCounter(cmd.Context(), rc, newPIN); err != nil {
						return err
					}
					_, err := fmt.Fprintln(cmd.OutOrStdout(), "User PIN unblocked")
					return err
				})
			}
			adminPIN, err := h.Secret(h.AdminPINEnvVar, "OpenPGP Admin PIN: ")
			if err != nil {
				return err
			}
			defer clear(adminPIN)
			newPIN, err := h.NewSecret(h.NewPINEnvVar, "New User PIN: ")
			if err != nil {
				return err
			}
			defer clear(newPIN)
			return h.WithCard(cmd.Context(), func(c *openpgp.Card) error {
				if err := c.VerifyPIN(cmd.Context(), openpgp.PW3Admin, adminPIN); err != nil {
					return err
				}
				if err := c.ResetRetryCounter(cmd.Context(), nil, newPIN); err != nil {
					return err
				}
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "User PIN unblocked")
				return err
			})
		},
	}
	unblockCmd.Flags().BoolVar(&useResetCode, "reset-code", false, "unblock using Reset Code instead of Admin PIN")
	cmd.AddCommand(unblockCmd)

	cmd.AddCommand(&cobra.Command{
		Use:   "set-reset-code",
		Short: "configure the OpenPGP Resetting Code (DO 0xD3)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			adminPIN, err := h.Secret(h.AdminPINEnvVar, "OpenPGP Admin PIN: ")
			if err != nil {
				return err
			}
			defer clear(adminPIN)
			rc, err := h.NewSecret(h.ResetCodeEnvVar, "New OpenPGP Reset Code: ")
			if err != nil {
				return err
			}
			defer clear(rc)
			return h.WithCard(cmd.Context(), func(c *openpgp.Card) error {
				if err := c.VerifyPIN(cmd.Context(), openpgp.PW3Admin, adminPIN); err != nil {
					return err
				}
				if err := c.PutData(cmd.Context(), openpgp.DOResetCode, rc); err != nil {
					return err
				}
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "OpenPGP reset code set")
				return err
			})
		},
	})

	cmd.AddCommand(&cobra.Command{
		Use:               "force-sig <on|off>",
		Aliases:           []string{"set-forcesig"},
		Short:             "require User PIN before every signature (on) or cache it (off)",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: oneArg(completeOnOff),
		RunE: func(cmd *cobra.Command, args []string) error {
			var force bool
			switch strings.ToLower(args[0]) {
			case "on", "true", "yes":
				force = true
			case "off", "false", "no":
				force = false
			default:
				return clierr.Usage("expected on or off, got %q", args[0])
			}
			adminPIN, err := h.Secret(h.AdminPINEnvVar, "OpenPGP Admin PIN: ")
			if err != nil {
				return err
			}
			defer clear(adminPIN)
			return h.WithCard(cmd.Context(), func(c *openpgp.Card) error {
				if err := c.VerifyPIN(cmd.Context(), openpgp.PW3Admin, adminPIN); err != nil {
					return err
				}
				if err := c.SetForceSig(cmd.Context(), force); err != nil {
					return err
				}
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "force-sig set to %v\n", force)
				return err
			})
		},
	})
	return cmd
}

func resetCmd(h Hooks) *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "reset",
		Short: fmt.Sprintf("factory-reset the OpenPGP applet on the %s (destroys all keys and PINs)", h.DeviceLabel),
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := h.Confirm(force, fmt.Sprintf("Factory-reset OpenPGP on %s and destroy all keys?", h.DeviceLabel)); err != nil {
				return err
			}
			return h.WithCard(cmd.Context(), func(c *openpgp.Card) error {
				if err := c.Reset(cmd.Context()); err != nil {
					return err
				}
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "OpenPGP card factory-reset complete")
				return err
			})
		},
	}
	cmd.Flags().BoolVarP(&force, "force", "f", false, "skip confirmation prompt")
	return cmd
}

func parsePINTypeArg(h Hooks, arg string) (pw openpgp.PINType, curEnv, newEnv, label string, err error) {
	switch strings.ToLower(arg) {
	case "user", "pw1":
		return openpgp.PW1Sign, h.PINEnvVar, h.NewPINEnvVar, "User PIN", nil
	case "admin", "pw3":
		return openpgp.PW3Admin, h.AdminPINEnvVar, h.NewAdminEnvVar, "Admin PIN", nil
	default:
		return 0, "", "", "", clierr.Usage("unknown PIN type %q (want user or admin)", arg)
	}
}

func writePubKeyPEM(w interface{ Write([]byte) (int, error) }, outPath string, pub any) error {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return fmt.Errorf("marshal public key: %w", err)
	}
	block := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if outPath != "" {
		if err := os.WriteFile(outPath, block, 0o600); err != nil {
			return err
		}
		_, err := fmt.Fprintf(w, "wrote public key to %s\n", outPath)
		return err
	}
	return termio.Output(w, outPath, block)
}
