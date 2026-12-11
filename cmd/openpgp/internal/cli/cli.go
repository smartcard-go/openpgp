// Package cli implements a simple, idiomatic Cobra CLI for any standard
// OpenPGP Smart Card 3.4 over PC/SC CCID or NFC.
package cli

import (
	"context"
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
	"github.com/smartcard-go/openpgp/pgpcmd"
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

	root.AddCommand(a.readersCmd())
	root.AddCommand(pgpcmd.Commands(pgpcmd.Hooks{
		DeviceLabel:     "OpenPGP card",
		PINEnvVar:       "OPENPGP_PIN",
		NewPINEnvVar:    "OPENPGP_NEW_PIN",
		AdminPINEnvVar:  "OPENPGP_ADMIN_PIN",
		NewAdminEnvVar:  "OPENPGP_NEW_ADMIN_PIN",
		ResetCodeEnvVar: "OPENPGP_RESET_CODE",
		Secret:          a.Prompter.Secret,
		NewSecret:       a.Prompter.NewSecret,
		Confirm:         a.Prompter.Confirm,
		WithCard:        a.withCard,
	})...)
	root.AddCommand(a.configCmd())

	a.wireCompletions(root)
	cobrax.AttachExamples(root, pgpcmd.Examples("", "openpgp"))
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
	defer func() { _ = conn.Close() }()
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
