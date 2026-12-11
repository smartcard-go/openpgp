package openpgp_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/smartcard-go/iso7816/tlv"
	"github.com/smartcard-go/openpgp"
	"github.com/smartcard-go/openpgp/openpgptest"
)

func TestOpenPGPCardEndToEnd(t *testing.T) {
	ctx := context.Background()
	virt := openpgptest.NewCard()
	card, err := openpgp.Select(ctx, virt)
	if err != nil {
		t.Fatalf("Select: %v", err)
	}

	// Admin PIN verification required for management commands.
	if err := card.SetCardholderName(ctx, "Alice"); !errors.Is(err, openpgp.ErrAuthRequired) {
		t.Fatalf("SetCardholderName without PW3 = %v, want ErrAuthRequired", err)
	}
	if err := card.VerifyPIN(ctx, openpgp.PW3Admin, []byte("wrong")); !errors.Is(err, openpgp.ErrWrongPIN) {
		t.Fatalf("VerifyPIN(wrong) = %v, want ErrWrongPIN", err)
	}
	if err := card.VerifyPIN(ctx, openpgp.PW3Admin, []byte("12345678")); err != nil {
		t.Fatalf("VerifyPIN(PW3): %v", err)
	}

	if err := card.SetCardholderName(ctx, "Developer<<Alice"); err != nil {
		t.Fatalf("SetCardholderName: %v", err)
	}
	if err := card.SetPublicKeyURL(ctx, "https://example.com/alice.asc"); err != nil {
		t.Fatalf("SetPublicKeyURL: %v", err)
	}
	if err := card.SetForceSig(ctx, false); err != nil {
		t.Fatalf("SetForceSig: %v", err)
	}

	// Ed25519 signing key.
	if err := card.SetAlgorithm(ctx, openpgp.SlotSignature, openpgp.AlgEd25519); err != nil {
		t.Fatalf("SetAlgorithm(Ed25519): %v", err)
	}
	sigPub, err := card.GenerateKey(ctx, openpgp.SlotSignature)
	if err != nil {
		t.Fatalf("GenerateKey(sig): %v", err)
	}
	edPub, ok := sigPub.(ed25519.PublicKey)
	if !ok {
		t.Fatalf("expected ed25519.PublicKey, got %T", sigPub)
	}

	// Cv25519 decryption key (ECDH).
	if err := card.SetAlgorithm(ctx, openpgp.SlotDecryption, openpgp.AlgCv25519); err != nil {
		t.Fatalf("SetAlgorithm(Cv25519): %v", err)
	}
	decPub, err := card.GenerateKey(ctx, openpgp.SlotDecryption)
	if err != nil {
		t.Fatalf("GenerateKey(dec): %v", err)
	}
	xPub, ok := decPub.(*ecdh.PublicKey)
	if !ok {
		t.Fatalf("expected *ecdh.PublicKey, got %T", decPub)
	}

	// Verify PW1Sign and sign.
	if err := card.VerifyPIN(ctx, openpgp.PW1Sign, []byte("123456")); err != nil {
		t.Fatalf("VerifyPIN(PW1Sign): %v", err)
	}
	msg := []byte("openpgp smartcard 3.4 test")
	sig, err := card.Sign(ctx, msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !ed25519.Verify(edPub, msg, sig) {
		t.Fatal("Ed25519 signature did not verify")
	}

	// Verify PW1Other and perform ECDH Decrypt.
	if err := card.VerifyPIN(ctx, openpgp.PW1Other, []byte("123456")); err != nil {
		t.Fatalf("VerifyPIN(PW1Other): %v", err)
	}
	ephem, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wantShared, err := ephem.ECDH(xPub)
	if err != nil {
		t.Fatal(err)
	}
	cipherDO := tlv.Append(nil, 0xA6, tlv.Append(nil, 0x7F49, tlv.Append(nil, 0x86, ephem.PublicKey().Bytes())))
	gotShared, err := card.Decrypt(ctx, cipherDO)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(gotShared, wantShared) {
		t.Fatalf("ECDH shared secret mismatch")
	}

	// Unblock / reset PW1 using verified PW3.
	if err := card.ResetRetryCounter(ctx, nil, []byte("654321")); err != nil {
		t.Fatalf("ResetRetryCounter: %v", err)
	}
	if err := card.VerifyPIN(ctx, openpgp.PW1Sign, []byte("654321")); err != nil {
		t.Fatalf("VerifyPIN(new PW1): %v", err)
	}

	info, err := card.Info(ctx)
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	if info.CardholderName != "Developer<<Alice" || info.PublicKeyURL != "https://example.com/alice.asc" || info.ForceSig || info.SignatureCount != 1 {
		t.Fatalf("unexpected Info: %+v", info)
	}

	if err := card.Reset(ctx); err != nil {
		t.Fatalf("Reset: %v", err)
	}
}
