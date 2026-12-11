package cli_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/openpgp/cmd/openpgp/internal/cli"
	"github.com/smartcard-go/openpgp/openpgptest"
	"github.com/smartcard-go/pcsc/pcsctest"
)

func runOpenPGP(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	var out, errBuf bytes.Buffer
	app := cli.NewApp()
	app.Out = &out
	app.Err = &errBuf
	app.Prompter.AskConfirm = func(string) bool { return true }
	err := cobrax.Execute(t.Context(), app.RootCmd(), args, &errBuf)
	return out.String(), errBuf.String(), err
}

func TestOpenPGPCLIEndToEndAndCompletions(t *testing.T) {
	card := openpgptest.NewCard()
	svc := pcsctest.Use(t)
	svc.AddReader("Nitrokey 3 OpenPGP CCID", &pcsctest.Card{Respond: card.Respond})

	t.Setenv("OPENPGP_ADMIN_PIN", "12345678")
	t.Setenv("OPENPGP_PIN", "123456")
	t.Setenv("OPENPGP_NEW_PIN", "654321")

	out, _, err := runOpenPGP(t, "readers")
	if err != nil || !strings.Contains(out, "Nitrokey 3") {
		t.Fatalf("readers = (%q, %v)", out, err)
	}

	if _, _, err := runOpenPGP(t, "cardholder", "set-name", "Alice<<Dev"); err != nil {
		t.Fatalf("set-name: %v", err)
	}
	out, _, err = runOpenPGP(t, "keys", "generate", "sig", "--algorithm", "ed25519")
	if err != nil || !strings.Contains(out, "BEGIN PUBLIC KEY") {
		t.Fatalf("keys generate = (%q, %v)", out, err)
	}
	out, _, err = runOpenPGP(t, "info")
	if err != nil || !strings.Contains(out, "Alice<<Dev") || !strings.Contains(out, "ed25519") {
		t.Fatalf("info = (%q, %v)", out, err)
	}
	if _, _, err := runOpenPGP(t, "pin", "change", "user"); err != nil {
		t.Fatalf("pin change: %v", err)
	}
	if _, _, err := runOpenPGP(t, "reset", "--force"); err != nil {
		t.Fatalf("reset: %v", err)
	}
	t.Setenv("OPENPGP_RESET_CODE", "87654321")
	if _, _, err := runOpenPGP(t, "pin", "verify", "user"); err != nil {
		t.Fatalf("pin verify user: %v", err)
	}
	if _, _, err := runOpenPGP(t, "pin", "set-reset-code"); err != nil {
		t.Fatalf("pin set-reset-code: %v", err)
	}
	if _, _, err := runOpenPGP(t, "pin", "force-sig", "on"); err != nil {
		t.Fatalf("pin force-sig on: %v", err)
	}

	// Verify dynamic reader and slot completions.
	compOut, _, err := runOpenPGP(t, "__complete", "--reader", "")
	if err != nil || !strings.Contains(compOut, "Nitrokey 3 OpenPGP CCID") {
		t.Fatalf("__complete --reader = (%q, %v)", compOut, err)
	}
	compOut, _, err = runOpenPGP(t, "__complete", "keys", "generate", "")
	if err != nil || !strings.Contains(compOut, "sig\t") || !strings.Contains(compOut, "aut\t") {
		t.Fatalf("__complete keys generate = (%q, %v)", compOut, err)
	}
}
