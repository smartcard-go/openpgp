package openpgp_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"testing"
	"time"

	protonpgp "github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	pgped25519 "github.com/ProtonMail/go-crypto/openpgp/ed25519"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	pgpx25519 "github.com/ProtonMail/go-crypto/openpgp/x25519"

	"github.com/smartcard-go/openpgp"
	"github.com/smartcard-go/openpgp/openpgptest"
)

func pinProvider(pin string) openpgp.KeyOption {
	return openpgp.WithPINFunc(func(openpgp.PINType) ([]byte, error) {
		return []byte(pin), nil
	})
}

// exportAndReparsePublicKey serializes entity as an ASCII-armored OpenPGP
// public key block and re-parses it using Proton's ReadArmoredKeyRing to prove
// all card-signed self-signatures and subkey bindings are RFC 4880 compliant.
func exportAndReparsePublicKey(t *testing.T, entity *protonpgp.Entity) protonpgp.EntityList {
	t.Helper()
	var buf bytes.Buffer
	arm, err := armor.Encode(&buf, protonpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatalf("armor.Encode: %v", err)
	}
	if err := entity.Serialize(arm); err != nil {
		t.Fatalf("entity.Serialize: %v", err)
	}
	if err := arm.Close(); err != nil {
		t.Fatalf("armor.Close: %v", err)
	}
	kr, err := protonpgp.ReadArmoredKeyRing(&buf)
	if err != nil {
		t.Fatalf("ReadArmoredKeyRing: %v", err)
	}
	if len(kr) != 1 {
		t.Fatalf("expected 1 entity in keyring, got %d", len(kr))
	}
	return kr
}

// buildCardEntity assembles a Proton openpgp.Entity backed by a hardware
// crypto.Signer (primary key) and optional crypto.Decrypter (encryption subkey),
// self-signing the User ID and subkey binding on the smart card.
func buildCardEntity(t *testing.T, primaryPub *packet.PublicKey, signer crypto.Signer, subPub *packet.PublicKey, decrypter crypto.Decrypter, now time.Time) *protonpgp.Entity {
	t.Helper()
	cfg := &packet.Config{Time: func() time.Time { return now }, DefaultHash: crypto.SHA256}
	primaryPriv := &packet.PrivateKey{PublicKey: *primaryPub, PrivateKey: signer}

	uid := packet.NewUserId("Alice Smartcard", "", "alice@example.com")
	if uid == nil {
		t.Fatal("packet.NewUserId returned nil")
	}
	selfSig := &packet.Signature{
		CreationTime:              now,
		SigType:                   packet.SigTypePositiveCert,
		PubKeyAlgo:                primaryPub.PubKeyAlgo,
		Hash:                      crypto.SHA256,
		IsPrimaryId:               new(true),
		FlagsValid:                true,
		FlagCertify:               true,
		FlagSign:                  true,
		IssuerKeyId:               &primaryPub.KeyId,
		IssuerFingerprint:         primaryPub.Fingerprint,
		PreferredSymmetric:        []uint8{uint8(packet.CipherAES256), uint8(packet.CipherAES128)},
		PreferredHash:             []uint8{8, 9, 10}, // SHA-256, SHA-384, SHA-512
	}
	if err := selfSig.SignUserId(uid.Id, primaryPub, primaryPriv, cfg); err != nil {
		t.Fatalf("self-sign UserId on card: %v", err)
	}

	entity := &protonpgp.Entity{
		PrimaryKey: primaryPub,
		PrivateKey: primaryPriv,
		Identities: map[string]*protonpgp.Identity{
			uid.Id: {
				Name:          uid.Id,
				UserId:        uid,
				SelfSignature: selfSig,
				Signatures:    []*packet.Signature{selfSig},
			},
		},
	}

	if subPub != nil && decrypter != nil {
		subPub.IsSubkey = true
		subPriv := &packet.PrivateKey{PublicKey: *subPub, PrivateKey: decrypter}
		subPriv.IsSubkey = true
		subSig := &packet.Signature{
			CreationTime:      now,
			SigType:           packet.SigTypeSubkeyBinding,
			PubKeyAlgo:        primaryPub.PubKeyAlgo,
			Hash:              crypto.SHA256,
			FlagsValid:        true,
			FlagEncryptStorage: true,
			FlagEncryptCommunications: true,
			IssuerKeyId:       &primaryPub.KeyId,
			IssuerFingerprint: primaryPub.Fingerprint,
		}
		if err := subSig.SignKey(subPub, primaryPriv, cfg); err != nil {
			t.Fatalf("sign subkey binding on card: %v", err)
		}
		entity.Subkeys = []protonpgp.Subkey{{
			PublicKey:  subPub,
			PrivateKey: subPriv,
			Sig:        subSig,
		}}
	}
	return entity
}

// buildECDSAP256Packet encodes a stdlib *ecdsa.PublicKey (P-256) as an RFC 6637
// v4 OpenPGP Public-Key packet and parses it through Proton's packet.Read.
func buildECDSAP256Packet(t *testing.T, pub *ecdsa.PublicKey, now time.Time) *packet.PublicKey {
	t.Helper()
	ecdhPub, err := pub.ECDH()
	if err != nil {
		t.Fatalf("pub.ECDH: %v", err)
	}
	point := ecdhPub.Bytes() // 65 bytes: 0x04 || X || Y
	oid := []byte{0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07}

	var body bytes.Buffer
	body.WriteByte(4) // v4
	var ts [4]byte
	binary.BigEndian.PutUint32(ts[:], uint32(now.Unix()))
	body.Write(ts[:])
	body.WriteByte(byte(packet.PubKeyAlgoECDSA))
	body.WriteByte(byte(len(oid)))
	body.Write(oid)
	// MPI for uncompressed point: 520 bits (leading byte 0x04 has 3 significant bits -> 3 + 64*8 = 515 bits).
	bitLen := uint16((len(point)-1)*8 + 3)
	var bl [2]byte
	binary.BigEndian.PutUint16(bl[:], bitLen)
	body.Write(bl[:])
	body.Write(point)

	// New-format packet header: tag 6 (Public-Key), 1-byte length (< 192).
	var pkt bytes.Buffer
	pkt.WriteByte(0xC0 | 6)
	pkt.WriteByte(byte(body.Len()))
	pkt.Write(body.Bytes())

	p, err := packet.Read(&pkt)
	if err != nil {
		t.Fatalf("packet.Read(ECDSA P-256): %v", err)
	}
	pk, ok := p.(*packet.PublicKey)
	if !ok {
		t.Fatalf("expected *packet.PublicKey, got %T", p)
	}
	return pk
}

func TestProtonOpenPGPRSAEndToEnd(t *testing.T) {
	ctx := context.Background()
	virt := openpgptest.NewCard()
	card, err := openpgp.Select(ctx, virt)
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	if err := card.VerifyPIN(ctx, openpgp.PW3Admin, []byte("12345678")); err != nil {
		t.Fatalf("VerifyPIN(PW3): %v", err)
	}

	// Generate RSA-2048 signing and decryption keys on the OpenPGP card.
	sigPubRaw, err := card.GenerateKey(ctx, openpgp.SlotSignature)
	if err != nil {
		t.Fatalf("GenerateKey(sig): %v", err)
	}
	decPubRaw, err := card.GenerateKey(ctx, openpgp.SlotDecryption)
	if err != nil {
		t.Fatalf("GenerateKey(dec): %v", err)
	}

	signer, err := card.Signer(ctx, openpgp.SlotSignature, openpgp.WithContext(ctx), pinProvider("123456"))
	if err != nil {
		t.Fatalf("card.Signer: %v", err)
	}
	decrypter, err := card.Decrypter(ctx, openpgp.WithContext(ctx), pinProvider("123456"))
	if err != nil {
		t.Fatalf("card.Decrypter: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	entity := buildCardEntity(
		t,
		packet.NewRSAPublicKey(now, sigPubRaw.(*rsa.PublicKey)),
		signer,
		packet.NewRSAPublicKey(now, decPubRaw.(*rsa.PublicKey)),
		decrypter,
		now,
	)

	// 1. Export armored public key and re-parse with Proton's keyring reader.
	pubRing := exportAndReparsePublicKey(t, entity)

	// 2. Armored detached signature computed on-card -> verified by Proton using ONLY the public keyring.
	message := "Signed on an OpenPGP 3.4 smart card and verified by Proton go-crypto!"
	var sigBuf bytes.Buffer
	cfg := &packet.Config{Time: func() time.Time { return now }, DefaultHash: crypto.SHA256}
	if err := protonpgp.ArmoredDetachSign(&sigBuf, entity, bytes.NewBufferString(message), cfg); err != nil {
		t.Fatalf("ArmoredDetachSign: %v", err)
	}
	verifiedBy, err := protonpgp.CheckArmoredDetachedSignature(pubRing, bytes.NewBufferString(message), &sigBuf, cfg)
	if err != nil {
		t.Fatalf("CheckArmoredDetachedSignature: %v", err)
	}
	if verifiedBy.PrimaryKey.KeyId != entity.PrimaryKey.KeyId {
		t.Fatalf("signer KeyId mismatch: got %X, want %X", verifiedBy.PrimaryKey.KeyId, entity.PrimaryKey.KeyId)
	}

	// 3. Encrypt with Proton to the exported public keyring -> decrypt on-card via PSO: DECIPHER.
	secret := "Top-secret payload encrypted by Proton OpenPGP and decrypted on smart card."
	var ctBuf bytes.Buffer
	ptWriter, err := protonpgp.Encrypt(&ctBuf, pubRing, nil, nil, cfg)
	if err != nil {
		t.Fatalf("protonpgp.Encrypt: %v", err)
	}
	if _, err := io.WriteString(ptWriter, secret); err != nil {
		t.Fatalf("write plaintext: %v", err)
	}
	if err := ptWriter.Close(); err != nil {
		t.Fatalf("close encryptor: %v", err)
	}

	md, err := protonpgp.ReadMessage(&ctBuf, protonpgp.EntityList{entity}, nil, cfg)
	if err != nil {
		t.Fatalf("protonpgp.ReadMessage (on-card decrypt): %v", err)
	}
	gotPlain, err := io.ReadAll(md.UnverifiedBody)
	if err != nil {
		t.Fatalf("read decrypted body: %v", err)
	}
	if string(gotPlain) != secret {
		t.Fatalf("decrypted plaintext = %q, want %q", gotPlain, secret)
	}
}

func TestProtonOpenPGPECDSAP256EndToEnd(t *testing.T) {
	ctx := context.Background()
	virt := openpgptest.NewCard()
	card, err := openpgp.Select(ctx, virt)
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	if err := card.VerifyPIN(ctx, openpgp.PW3Admin, []byte("12345678")); err != nil {
		t.Fatalf("VerifyPIN(PW3): %v", err)
	}
	if err := card.SetAlgorithm(ctx, openpgp.SlotSignature, openpgp.AlgP256); err != nil {
		t.Fatalf("SetAlgorithm(P256): %v", err)
	}
	pubRaw, err := card.GenerateKey(ctx, openpgp.SlotSignature)
	if err != nil {
		t.Fatalf("GenerateKey(P256): %v", err)
	}

	signer, err := card.Signer(ctx, openpgp.SlotSignature, openpgp.WithContext(ctx), pinProvider("123456"))
	if err != nil {
		t.Fatalf("card.Signer: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	pubPkt := buildECDSAP256Packet(t, pubRaw.(*ecdsa.PublicKey), now)
	entity := buildCardEntity(t, pubPkt, signer, nil, nil, now)
	pubRing := exportAndReparsePublicKey(t, entity)

	message := "ECDSA NIST P-256 signature from OpenPGP smart card verified by Proton!"
	var sigBuf bytes.Buffer
	cfg := &packet.Config{Time: func() time.Time { return now }, DefaultHash: crypto.SHA256}
	if err := protonpgp.ArmoredDetachSign(&sigBuf, entity, bytes.NewBufferString(message), cfg); err != nil {
		t.Fatalf("ArmoredDetachSign(P-256): %v", err)
	}
	if _, err := protonpgp.CheckArmoredDetachedSignature(pubRing, bytes.NewBufferString(message), &sigBuf, cfg); err != nil {
		t.Fatalf("CheckArmoredDetachedSignature(P-256): %v", err)
	}
}

func TestProtonOpenPGPEd25519AndX25519Interop(t *testing.T) {
	ctx := context.Background()
	virt := openpgptest.NewCard()
	card, err := openpgp.Select(ctx, virt)
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	if err := card.VerifyPIN(ctx, openpgp.PW3Admin, []byte("12345678")); err != nil {
		t.Fatalf("VerifyPIN(PW3): %v", err)
	}

	// 1. Ed25519 signature produced on-card -> verified by Proton's RFC 9580 ed25519 verifier.
	if err := card.SetAlgorithm(ctx, openpgp.SlotSignature, openpgp.AlgEd25519); err != nil {
		t.Fatalf("SetAlgorithm(Ed25519): %v", err)
	}
	edPubRaw, err := card.GenerateKey(ctx, openpgp.SlotSignature)
	if err != nil {
		t.Fatalf("GenerateKey(Ed25519): %v", err)
	}
	edSigner, err := card.Signer(ctx, openpgp.SlotSignature, openpgp.WithContext(ctx), pinProvider("123456"))
	if err != nil {
		t.Fatalf("card.Signer(Ed25519): %v", err)
	}
	msg := []byte("RFC 9580 Ed25519 card signature verified by Proton go-crypto")
	sig, err := edSigner.Sign(rand.Reader, msg, crypto.Hash(0))
	if err != nil {
		t.Fatalf("Ed25519 Sign: %v", err)
	}
	protonEdPub := &pgped25519.PublicKey{Point: []byte(edPubRaw.(ed25519.PublicKey))}
	if !pgped25519.Verify(protonEdPub, msg, sig) {
		t.Fatal("Proton ed25519.Verify rejected smartcard Ed25519 signature")
	}

	// 2. X25519 session key encrypted by Proton's RFC 9580 x25519.Encrypt ->
	//    unwrapped using the OpenPGP card's on-card Cv25519 ECDH (PSO: DECIPHER)!
	if err := card.SetAlgorithm(ctx, openpgp.SlotDecryption, openpgp.AlgCv25519); err != nil {
		t.Fatalf("SetAlgorithm(Cv25519): %v", err)
	}
	xPubRaw, err := card.GenerateKey(ctx, openpgp.SlotDecryption)
	if err != nil {
		t.Fatalf("GenerateKey(Cv25519): %v", err)
	}
	xPubBytes := xPubRaw.(*ecdh.PublicKey).Bytes()

	wantSessionKey := make([]byte, 32)
	_, _ = rand.Read(wantSessionKey)
	ephemPub, wrappedKey, err := pgpx25519.Encrypt(rand.Reader, &pgpx25519.PublicKey{Point: xPubBytes}, wantSessionKey)
	if err != nil {
		t.Fatalf("Proton x25519.Encrypt: %v", err)
	}

	if err := card.VerifyPIN(ctx, openpgp.PW1Other, []byte("123456")); err != nil {
		t.Fatalf("VerifyPIN(PW1Other): %v", err)
	}
	shared, err := card.ECDH(ctx, ephemPub)
	if err != nil {
		t.Fatalf("card.ECDH: %v", err)
	}
	// RFC 9580 §5.1.6 X25519 KDF: HKDF-SHA256(ephem || static || shared, info="OpenPGP X25519", len=16).
	ikm := bytes.Join([][]byte{ephemPub, xPubBytes, shared}, nil)
	kek, err := hkdf.Key(sha256.New, ikm, nil, "OpenPGP X25519", 16)
	if err != nil {
		t.Fatalf("hkdf.Key: %v", err)
	}
	gotSessionKey, err := aesKeyUnwrap(kek, wrappedKey)
	if err != nil {
		t.Fatalf("aesKeyUnwrap: %v", err)
	}
	if !bytes.Equal(gotSessionKey, wantSessionKey) {
		t.Fatalf("recovered X25519 session key mismatch")
	}
}

// aesKeyUnwrap implements RFC 3394 AES Key Unwrap to verify Proton's X25519
// session key encryption end-to-end with the smart card's ECDH output.
func aesKeyUnwrap(kek, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	n := len(ciphertext)/8 - 1
	a := bytes.Clone(ciphertext[:8])
	r := make([][]byte, n)
	for i := range n {
		r[i] = bytes.Clone(ciphertext[(i+1)*8 : (i+2)*8])
	}
	var buf [16]byte
	for j := 5; j >= 0; j-- {
		for i := n; i >= 1; i-- {
			t := uint64(n*j + i)
			copy(buf[:8], a)
			v := binary.BigEndian.Uint64(buf[:8]) ^ t
			binary.BigEndian.PutUint64(buf[:8], v)
			copy(buf[8:], r[i-1])
			block.Decrypt(buf[:], buf[:])
			copy(a, buf[:8])
			copy(r[i-1], buf[8:])
		}
	}
	if !bytes.Equal(a, []byte{0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6}) {
		return nil, io.ErrUnexpectedEOF
	}
	return bytes.Join(r, nil), nil
}
