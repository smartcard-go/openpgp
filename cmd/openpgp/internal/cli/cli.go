// Package cli implements a simple, idiomatic Cobra CLI for any standard
// OpenPGP Smart Card 3.4 over PC/SC CCID or NFC.
package cli

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/clikit/config"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/clikit/termio"
	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/openpgp"
	"github.com/smartcard-go/pcsc"
	"github.com/spf13/cobra"
)

// App holds runtime streams and flags for one openpgp CLI invocation.
type App struct {
	In       io.Reader
	Out      io.Writer
	Err      io.Writer
	Prompter termio.Prompter

	ConfigFile string
	ConfigUsed string
	Reader     string
}

// NewApp returns an App wired to standard OS I/O and terminal prompts.
func NewApp() *App {
	return &App{
		In:       os.Stdin,
		Out:      os.Stdout,
		Err:      os.Stderr,
		Prompter: termio.NewPrompter(),
	}
}

// Main runs the openpgp CLI and returns its process exit code.
func Main(args []string) int {
	return cobrax.Main(NewApp().RootCmd(), args, classifyError)
}

func classifyError(err error) (int, bool) {
	switch {
	case errors.Is(err, openpgp.ErrNotFound):
		return clierr.ExitNoCard, true
	case errors.Is(err, openpgp.ErrWrongPIN), errors.Is(err, openpgp.ErrPINBlocked), errors.Is(err, openpgp.ErrAuthRequired):
		return clierr.ExitAuth, true
	}
	return 0, false
}

// RootCmd builds the idiomatic Cobra command tree with rich shell completions.
func (a *App) RootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "openpgp",
		Short:         "Manage any OpenPGP Smart Card 3.4 over PC/SC CCID or NFC",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			return a.loadConfig(cmd)
		},
	}
	root.SetIn(a.In)
	root.SetOut(a.Out)
	root.SetErr(a.Err)

	pf := root.PersistentFlags()
	pf.StringVar(&a.ConfigFile, "config", "", "config file path (YAML, TOML, or JSON)")
	pf.StringVarP(&a.Reader, "reader", "r", "", "PC/SC reader name, substring, or index")

	root.AddCommand(
		a.readersCmd(),
		a.infoCmd(),
		a.cardholderCmd(),
		a.keysCmd(),
		a.pinCmd(),
		a.resetCmd(),
		a.configCmd(),
	)

	a.wireCompletions(root)
	cobrax.ApplyNoFileCompletions(root)
	return root
}

func (a *App) loadConfig(cmd *cobra.Command) error {
	v, used, err := config.Load(cmd, config.Options{
		AppName:       "openpgp",
		EnvPrefix:     "OPENPGP",
		ConfigFile:    a.ConfigFile,
		ForbiddenKeys: append(config.DefaultForbiddenSecretKeys, "admin_pin", "admin-pin", "reset_code", "reset-code"),
	})
	if err != nil {
		return err
	}
	a.ConfigUsed = used
	a.Reader = v.GetString("reader")
	return nil
}

func (a *App) withCard(ctx context.Context, fn func(*openpgp.Card) error) error {
	readers, err := pcsc.ReadersContext(ctx)
	if err != nil {
		return clierr.Explain("PC/SC smartcard daemon unavailable", err)
	}
	if len(readers) == 0 {
		return clierr.Explain("no smartcard readers attached", clierr.ErrNoCard)
	}

	names := make([]string, len(readers))
	for i, r := range readers {
		names[i] = string(r)
	}
	selected := readers[0]
	if strings.TrimSpace(a.Reader) != "" {
		name, err := cobrax.SelectReader(names, a.Reader)
		if err != nil {
			return err
		}
		selected = pcsc.Reader(name)
	} else if len(readers) > 1 {
		for _, r := range readers {
			if conn, err := r.Connect(ctx); err == nil {
				var ok bool
				_ = conn.Transact(ctx, func(tx *pcsc.Tx) error {
					_, selErr := openpgp.Select(ctx, tx, iso7816.WithExtendedLength())
					ok = selErr == nil
					return nil
				})
				_ = conn.Close()
				if ok {
					selected = r
					break
				}
			}
		}
	}

	conn, err := selected.Connect(ctx)
	if err != nil {
		return clierr.Explain(fmt.Sprintf("connect %s: %v", selected, err), clierr.ErrNoCard)
	}
	defer conn.Close()
	return conn.Transact(ctx, func(tx *pcsc.Tx) error {
		card, err := openpgp.Select(ctx, tx, iso7816.WithExtendedLength())
		if err != nil {
			return err
		}
		return fn(card)
	})
}

func (a *App) readersCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "readers",
		Short: "list attached PC/SC smartcard readers",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			readers, err := pcsc.ReadersContext(cmd.Context())
			if err != nil {
				return err
			}
			if len(readers) == 0 {
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "no smartcard readers attached")
				return err
			}
			s := sheet.New(cmd.OutOrStdout())
			s.Header("#", "reader")
			for i, r := range readers {
				s.Row(strconv.Itoa(i), string(r))
			}
			return s.Flush()
		},
	}
}

func (a *App) infoCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "info",
		Short: "show OpenPGP card version, cardholder, PIN retries, and key slots",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.withCard(cmd.Context(), func(c *openpgp.Card) error {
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
				s.Row("PIN retries", fmt.Sprintf("user=%d reset=%d admin=%d", info.PINRetries, info.ResetCodeRetries, info.AdminPINRetries))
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
				return s.Flush()
			})
		},
	}
}

func (a *App) cardholderCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cardholder",
		Short: "update cardholder name or public key URL",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "set-name <NAME>",
		Short: "set cardholder name (e.g. 'Last<<First')",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			adminPIN, err := a.Prompter.Secret("OPENPGP_ADMIN_PIN", "OpenPGP Admin PIN: ")
			if err != nil {
				return err
			}
			defer clear(adminPIN)
			return a.withCard(cmd.Context(), func(c *openpgp.Card) error {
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
			adminPIN, err := a.Prompter.Secret("OPENPGP_ADMIN_PIN", "OpenPGP Admin PIN: ")
			if err != nil {
				return err
			}
			defer clear(adminPIN)
			return a.withCard(cmd.Context(), func(c *openpgp.Card) error {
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

func (a *App) keysCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "keys",
		Short: "generate or export OpenPGP card keys",
	}
	var algName, outPath string
	genCmd := &cobra.Command{
		Use:   "generate <sig|dec|aut>",
		Short: "generate a new key pair on the card",
		Args:  cobra.ExactArgs(1),
		ValidArgsFunction: cobrax.CompleteArgs(completeSlots),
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
			adminPIN, err := a.Prompter.Secret("OPENPGP_ADMIN_PIN", "OpenPGP Admin PIN: ")
			if err != nil {
				return err
			}
			defer clear(adminPIN)

			return a.withCard(cmd.Context(), func(c *openpgp.Card) error {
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

	var exportOut string
	exportCmd := &cobra.Command{
		Use:               "export <sig|dec|aut>",
		Short:             "export the public key from a slot as PEM",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobrax.CompleteArgs(completeSlots),
		RunE: func(cmd *cobra.Command, args []string) error {
			slot, err := openpgp.ParseKeySlot(args[0])
			if err != nil {
				return clierr.Usage("%v", err)
			}
			return a.withCard(cmd.Context(), func(c *openpgp.Card) error {
				pub, err := c.PublicKey(cmd.Context(), slot)
				if err != nil {
					return err
				}
				return writePubKeyPEM(cmd.OutOrStdout(), exportOut, pub)
			})
		},
	}
	exportCmd.Flags().StringVarP(&exportOut, "out", "o", "", "write PEM public key to file")

	cmd.AddCommand(genCmd, exportCmd)
	return cmd
}

func (a *App) pinCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "pin",
		Short: "change PINs, unblock User PIN, or toggle force-sig",
	}
	cmd.AddCommand(&cobra.Command{
		Use:               "change <user|admin>",
		Short:             "change User PIN (PW1) or Admin PIN (PW3)",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobrax.CompleteArgs(completePINTypes),
		RunE: func(cmd *cobra.Command, args []string) error {
			var pw openpgp.PINType
			var curEnv, newEnv, label string
			switch strings.ToLower(args[0]) {
			case "user", "pw1":
				pw, curEnv, newEnv, label = openpgp.PW1Sign, "OPENPGP_PIN", "OPENPGP_NEW_PIN", "User PIN"
			case "admin", "pw3":
				pw, curEnv, newEnv, label = openpgp.PW3Admin, "OPENPGP_ADMIN_PIN", "OPENPGP_NEW_ADMIN_PIN", "Admin PIN"
			default:
				return clierr.Usage("unknown PIN type %q (want user or admin)", args[0])
			}
			cur, err := a.Prompter.Secret(curEnv, "Current "+label+": ")
			if err != nil {
				return err
			}
			defer clear(cur)
			next, err := a.Prompter.NewSecret(newEnv, "New "+label+": ")
			if err != nil {
				return err
			}
			defer clear(next)
			return a.withCard(cmd.Context(), func(c *openpgp.Card) error {
				if err := c.ChangePIN(cmd.Context(), pw, cur, next); err != nil {
					return err
				}
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "%s changed\n", label)
				return err
			})
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "unblock",
		Short: "unblock and reset User PIN (PW1) using Admin PIN (PW3)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			adminPIN, err := a.Prompter.Secret("OPENPGP_ADMIN_PIN", "OpenPGP Admin PIN: ")
			if err != nil {
				return err
			}
			defer clear(adminPIN)
			newPIN, err := a.Prompter.NewSecret("OPENPGP_NEW_PIN", "New User PIN: ")
			if err != nil {
				return err
			}
			defer clear(newPIN)
			return a.withCard(cmd.Context(), func(c *openpgp.Card) error {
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
	})
	cmd.AddCommand(&cobra.Command{
		Use:               "force-sig <on|off>",
		Short:             "require User PIN before every signature (on) or cache it (off)",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobrax.CompleteArgs(completeOnOff),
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
			adminPIN, err := a.Prompter.Secret("OPENPGP_ADMIN_PIN", "OpenPGP Admin PIN: ")
			if err != nil {
				return err
			}
			defer clear(adminPIN)
			return a.withCard(cmd.Context(), func(c *openpgp.Card) error {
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

func (a *App) resetCmd() *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "reset",
		Short: "factory-reset the OpenPGP card (destroys all keys and PINs)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := a.Prompter.Confirm(force, "Factory-reset OpenPGP card and destroy all keys?"); err != nil {
				return err
			}
			return a.withCard(cmd.Context(), func(c *openpgp.Card) error {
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

func (a *App) configCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "config", Short: "show resolved CLI configuration"}
	cmd.AddCommand(&cobra.Command{
		Use:   "show",
		Short: "show active non-secret CLI configuration",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s := sheet.New(cmd.OutOrStdout())
			cfg := a.ConfigUsed
			if cfg == "" {
				cfg = "(none)"
			}
			s.Row("Config file", cfg)
			if a.Reader != "" {
				s.Row("Reader", a.Reader)
			}
			return s.Flush()
		},
	})
	return cmd
}

func (a *App) wireCompletions(root *cobra.Command) {
	cobrax.RegisterFlagCompletions(root, map[string]cobrax.CompletionFunc{
		"config": cobrax.CompleteFileExts("yaml", "yml", "toml", "json"),
		"reader": cobrax.CompleteReaders(listPCSCReaders),
		"algorithm": cobrax.CompleteStatic(
			"rsa2048\tRSA 2048-bit",
			"rsa3072\tRSA 3072-bit",
			"rsa4096\tRSA 4096-bit",
			"nistp256\tNIST P-256 (ECDSA/ECDH)",
			"nistp384\tNIST P-384 (ECDSA/ECDH)",
			"nistp521\tNIST P-521 (ECDSA/ECDH)",
			"ed25519\tEd25519 (EdDSA)",
			"cv25519\tCurve25519 (ECDH)",
		),
		"out": cobrax.CompleteFileExts("pem", "pub"),
	})
}

func listPCSCReaders() ([]string, error) {
	readers, err := pcsc.Readers()
	if err != nil {
		return nil, err
	}
	names := make([]string, len(readers))
	for i, r := range readers {
		names[i] = string(r)
	}
	return names, nil
}

func completeSlots() ([]string, cobra.ShellCompDirective) {
	return []string{
		"sig\tSignature key slot",
		"dec\tDecryption key slot",
		"aut\tAuthentication key slot",
	}, cobra.ShellCompDirectiveNoFileComp | cobra.ShellCompDirectiveKeepOrder
}

func completePINTypes() ([]string, cobra.ShellCompDirective) {
	return []string{
		"user\tUser PIN (PW1)",
		"admin\tAdmin PIN (PW3)",
	}, cobra.ShellCompDirectiveNoFileComp | cobra.ShellCompDirectiveKeepOrder
}

func completeOnOff() ([]string, cobra.ShellCompDirective) {
	return []string{
		"on\tRequire PIN for every signature",
		"off\tCache PIN for the session",
	}, cobra.ShellCompDirectiveNoFileComp | cobra.ShellCompDirectiveKeepOrder
}

func writePubKeyPEM(w io.Writer, outPath string, pub any) error {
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
	_, err = w.Write(block)
	return err
}
