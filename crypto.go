package openpgp

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"

	"github.com/smartcard-go/iso7816/tlv"
)

// KeyOption configures a hardware [Signer] or [Decrypter] backed by a [Card].
type KeyOption func(*keyConfig)

type keyConfig struct {
	ctx   context.Context
	pinFn func(PINType) ([]byte, error)
}

// WithContext sets the context used by [Signer.Sign] and [Decrypter.Decrypt].
func WithContext(ctx context.Context) KeyOption {
	return func(c *keyConfig) { c.ctx = ctx }
}

// WithPINFunc supplies a callback invoked before signing or decrypting to
// verify PW1 (PW1Sign for SlotSignature; PW1Other for SlotDecryption and
// SlotAuthentication). The returned slice is zeroed immediately after use.
func WithPINFunc(fn func(PINType) ([]byte, error)) KeyOption {
	return func(c *keyConfig) { c.pinFn = fn }
}

func resolveKeyConfig(opts []KeyOption) keyConfig {
	cfg := keyConfig{ctx: context.Background()}
	for _, fn := range opts {
		if fn != nil {
			fn(&cfg)
		}
	}
	if cfg.ctx == nil {
		cfg.ctx = context.Background()
	}
	return cfg
}

// ECDH performs on-card ECDH key agreement via PSO: DECIPHER (0x2A 80 86) with
// the Decryption slot (NIST P-256/P-384/P-521 or Cv25519). peerPublicKey is
// the raw uncompressed NIST point (0x04||X||Y) or 32-byte X25519 u-coordinate.
// Requires PW1Other verification.
func (c *Card) ECDH(ctx context.Context, peerPublicKey []byte) ([]byte, error) {
	cipherDO := tlv.Append(nil, 0xA6, tlv.Append(nil, 0x7F49, tlv.Append(nil, 0x86, peerPublicKey)))
	return c.Decrypt(ctx, cipherDO)
}

// Signer implements [crypto.Signer] backed by the OpenPGP card's Signature
// (PSO: CDS) or Authentication (INTERNAL AUTHENTICATE) key slot.
type Signer struct {
	card *Card
	slot KeySlot
	pub  crypto.PublicKey
	cfg  keyConfig
}

// Signer returns a [crypto.Signer] for slot (SlotSignature or SlotAuthentication).
func (c *Card) Signer(ctx context.Context, slot KeySlot, opts ...KeyOption) (*Signer, error) {
	if slot != SlotSignature && slot != SlotAuthentication {
		return nil, fmt.Errorf("openpgp: slot %v does not support signing", slot)
	}
	pub, err := c.PublicKey(ctx, slot)
	if err != nil {
		return nil, err
	}
	cfg := resolveKeyConfig(opts)
	if cfg.ctx == nil {
		cfg.ctx = ctx
	}
	return &Signer{card: c, slot: slot, pub: pub, cfg: cfg}, nil
}

// Public implements [crypto.Signer].
func (s *Signer) Public() crypto.PublicKey { return s.pub }

// Sign implements [crypto.Signer] using OpenPGP Smart Card 3.4 §7.2.10:
//   - RSA: wraps digest in ASN.1 DigestInfo and signs with PKCS#1 v1.5
//   - ECDSA: signs digest and encodes the card's raw r||s into ASN.1 DER
//   - Ed25519: signs message bytes directly (opts.HashFunc() == 0)
func (s *Signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	ctx := s.cfg.ctx
	pw := PW1Sign
	if s.slot == SlotAuthentication {
		pw = PW1Other
	}
	if s.cfg.pinFn != nil {
		pin, err := s.cfg.pinFn(pw)
		if err != nil {
			return nil, err
		}
		defer clear(pin)
		if err := s.card.VerifyPIN(ctx, pw, pin); err != nil {
			return nil, err
		}
	}

	payload := digest
	switch s.pub.(type) {
	case *rsa.PublicKey:
		var h crypto.Hash
		if opts != nil {
			h = opts.HashFunc()
		}
		di, err := encodeDigestInfo(h, digest)
		if err != nil {
			return nil, err
		}
		payload = di
	case ed25519.PublicKey:
		if opts != nil && opts.HashFunc() != 0 {
			return nil, errors.New("openpgp: Ed25519 cannot sign pre-hashed messages")
		}
	}

	var sig []byte
	var err error
	if s.slot == SlotSignature {
		sig, err = s.card.Sign(ctx, payload)
	} else {
		sig, err = s.card.Authenticate(ctx, payload)
	}
	if err != nil {
		return nil, err
	}

	if _, isECDSA := s.pub.(*ecdsa.PublicKey); isECDSA {
		return rawECDSAToDER(sig)
	}
	return sig, nil
}

// Decrypter implements [crypto.Decrypter] backed by the OpenPGP card's
// Decryption slot (PSO: DECIPHER).
type Decrypter struct {
	card *Card
	pub  crypto.PublicKey
	cfg  keyConfig
}

// Decrypter returns a [crypto.Decrypter] for SlotDecryption.
func (c *Card) Decrypter(ctx context.Context, opts ...KeyOption) (*Decrypter, error) {
	pub, err := c.PublicKey(ctx, SlotDecryption)
	if err != nil {
		return nil, err
	}
	cfg := resolveKeyConfig(opts)
	if cfg.ctx == nil {
		cfg.ctx = ctx
	}
	return &Decrypter{card: c, pub: pub, cfg: cfg}, nil
}

// Public implements [crypto.Decrypter].
func (d *Decrypter) Public() crypto.PublicKey { return d.pub }

// Decrypt implements [crypto.Decrypter] using OpenPGP Smart Card 3.4 §7.2.11:
//   - RSA: sends 0x00 || ciphertext to PSO: DECIPHER (PKCS#1 v1.5 decryption)
//   - ECDH (*ecdh.PublicKey / *ecdsa.PublicKey): wraps peer public key in
//     Cipher DO A6->7F49->86 and returns the raw shared secret Z.
func (d *Decrypter) Decrypt(_ io.Reader, msg []byte, _ crypto.DecrypterOpts) ([]byte, error) {
	ctx := d.cfg.ctx
	if d.cfg.pinFn != nil {
		pin, err := d.cfg.pinFn(PW1Other)
		if err != nil {
			return nil, err
		}
		defer clear(pin)
		if err := d.card.VerifyPIN(ctx, PW1Other, pin); err != nil {
			return nil, err
		}
	}

	switch d.pub.(type) {
	case *rsa.PublicKey:
		padded := make([]byte, 1+len(msg))
		padded[0] = 0x00 // OpenPGP 3.4 §7.2.11 padding indicator for RSA
		copy(padded[1:], msg)
		return d.card.Decrypt(ctx, padded)
	case *ecdh.PublicKey, *ecdsa.PublicKey:
		return d.card.ECDH(ctx, msg)
	default:
		return nil, fmt.Errorf("openpgp: unsupported decryption public key type %T", d.pub)
	}
}

// RFC 8017 §9.2 ASN.1 DigestInfo prefixes (OID + NULL + OCTET STRING header).
var digestInfoPrefixes = map[crypto.Hash][]byte{
	crypto.SHA1:   {0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14},
	crypto.SHA224: {0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04, 0x05, 0x00, 0x04, 0x1c},
	crypto.SHA256: {0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20},
	crypto.SHA384: {0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30},
	crypto.SHA512: {0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40},
}

func encodeDigestInfo(h crypto.Hash, digest []byte) ([]byte, error) {
	if h == 0 {
		return digest, nil
	}
	if len(digest) != h.Size() {
		return nil, fmt.Errorf("openpgp: digest length %d does not match %v (%d)", len(digest), h, h.Size())
	}
	pfx, ok := digestInfoPrefixes[h]
	if !ok {
		return nil, fmt.Errorf("openpgp: unsupported RSA signature hash %v", h)
	}
	out := make([]byte, len(pfx)+len(digest))
	copy(out, pfx)
	copy(out[len(pfx):], digest)
	return out, nil
}

func rawECDSAToDER(raw []byte) ([]byte, error) {
	if len(raw) == 0 || len(raw)%2 != 0 {
		return nil, fmt.Errorf("openpgp: invalid raw ECDSA signature length %d", len(raw))
	}
	half := len(raw) / 2
	return asn1.Marshal(struct{ R, S *big.Int }{
		R: new(big.Int).SetBytes(raw[:half]),
		S: new(big.Int).SetBytes(raw[half:]),
	})
}
