// Package openpgp implements the standard OpenPGP Smart Card 3.4 protocol
// (AID D2 76 00 01 24 01) over ISO/IEC 7816-4 (PC/SC CCID or NFC).
//
// It works with any compliant OpenPGP smart card (such as Nitrokey, Gnuk,
// SmartPGP, JavaCard OpenPGP applets, and YubiKey). Vendor-specific extensions
// (such as YubiKey touch policies and hardware attestation) belong in
// vendor-specific extension packages like github.com/smartcard-go/yubikey/openpgp.
package openpgp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"
)

// AIDPrefix is the standard OpenPGP Smart Card application identifier prefix
// (D2 76 00 01 24 01).
var AIDPrefix = []byte{0xD2, 0x76, 0x00, 0x01, 0x24, 0x01}

// Standard OpenPGP Smart Card 3.4 instruction bytes.
const (
	insVerify          byte = 0x20
	insChangeRefData   byte = 0x24
	insPSO             byte = 0x2A
	insResetRetry      byte = 0x2C
	insActivateFile    byte = 0x44
	insGenerateKeyPair byte = 0x47
	insInternalAuth    byte = 0x88
	insGetData         byte = 0xCA
	insPutData         byte = 0xDA
	insTerminateDF     byte = 0xE6
)

// Standard OpenPGP Smart Card 3.4 Data Object (DO) tags.
const (
	DOAID              uint16 = 0x004F
	DOCardholderName   uint16 = 0x005B
	DOCardholderData   uint16 = 0x0065
	DOAppRelatedData   uint16 = 0x006E
	DOSecuritySupport  uint16 = 0x007A
	DOAlgSig           uint16 = 0x00C1
	DOAlgDec           uint16 = 0x00C2
	DOAlgAut           uint16 = 0x00C3
	DOPWStatus         uint16 = 0x00C4
	DOResetCode        uint16 = 0x00D3
	DOKDF              uint16 = 0x00F9
	DOPublicKeyURL     uint16 = 0x5F50
	DOCardholderCert   uint16 = 0x7F21
)

var (
	// ErrNotFound is returned when the OpenPGP applet or requested key/DO is absent.
	ErrNotFound = errors.New("openpgp: not found")

	// ErrAuthRequired is returned when PW1 or PW3 verification is required.
	ErrAuthRequired = errors.New("openpgp: PIN verification required")

	// ErrWrongPIN is returned when a PIN verification fails.
	ErrWrongPIN = errors.New("openpgp: wrong PIN")

	// ErrPINBlocked is returned when a PIN retry counter reaches zero.
	ErrPINBlocked = errors.New("openpgp: PIN blocked")
)

// PINType identifies an OpenPGP Smart Card password reference.
type PINType byte

const (
	// PW1Sign verifies the user PIN for signing operations (P2=0x81).
	PW1Sign PINType = 0x81
	// PW1Other verifies the user PIN for decryption and authentication (P2=0x82).
	PW1Other PINType = 0x82
	// PW3Admin verifies the admin PIN for management operations (P2=0x83).
	PW3Admin PINType = 0x83
)

// KeySlot identifies one of the three standard OpenPGP card key slots.
type KeySlot byte

const (
	SlotSignature      KeySlot = 0x01 // CRT B6 00
	SlotDecryption     KeySlot = 0x02 // CRT B8 00
	SlotAuthentication KeySlot = 0x03 // CRT A4 00
)

// String returns "sig", "dec", or "aut".
func (s KeySlot) String() string {
	switch s {
	case SlotSignature:
		return "sig"
	case SlotDecryption:
		return "dec"
	case SlotAuthentication:
		return "aut"
	default:
		return fmt.Sprintf("slot(0x%02X)", byte(s))
	}
}

// ParseKeySlot parses "sig"/"signature", "dec"/"decryption", or "aut"/"auth"/"authentication".
func ParseKeySlot(s string) (KeySlot, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "sig", "sign", "signature":
		return SlotSignature, nil
	case "dec", "enc", "decrypt", "decryption":
		return SlotDecryption, nil
	case "aut", "auth", "authenticate", "authentication":
		return SlotAuthentication, nil
	default:
		return 0, fmt.Errorf("openpgp: unknown key slot %q (want sig, dec, or aut)", s)
	}
}

func (s KeySlot) crt() []byte {
	switch s {
	case SlotSignature:
		return []byte{0xB6, 0x00}
	case SlotDecryption:
		return []byte{0xB8, 0x00}
	case SlotAuthentication:
		return []byte{0xA4, 0x00}
	default:
		return nil
	}
}

func (s KeySlot) algTag() uint16 {
	switch s {
	case SlotSignature:
		return DOAlgSig
	case SlotDecryption:
		return DOAlgDec
	case SlotAuthentication:
		return DOAlgAut
	default:
		return 0
	}
}

// Algorithm identifies a standard OpenPGP Smart Card 3.4 key algorithm.
type Algorithm string

const (
	AlgRSA2048 Algorithm = "rsa2048"
	AlgRSA3072 Algorithm = "rsa3072"
	AlgRSA4096 Algorithm = "rsa4096"
	AlgP256    Algorithm = "nistp256"
	AlgP384    Algorithm = "nistp384"
	AlgP521    Algorithm = "nistp521"
	AlgEd25519 Algorithm = "ed25519"
	AlgCv25519 Algorithm = "cv25519"
)

// ParseAlgorithm normalizes an OpenPGP algorithm name.
func ParseAlgorithm(s string) (Algorithm, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "rsa2048", "rsa-2048":
		return AlgRSA2048, nil
	case "rsa3072", "rsa-3072":
		return AlgRSA3072, nil
	case "rsa4096", "rsa-4096":
		return AlgRSA4096, nil
	case "p256", "p-256", "nistp256", "eccp256":
		return AlgP256, nil
	case "p384", "p-384", "nistp384", "eccp384":
		return AlgP384, nil
	case "p521", "p-521", "nistp521", "eccp521":
		return AlgP521, nil
	case "ed25519":
		return AlgEd25519, nil
	case "cv25519", "x25519":
		return AlgCv25519, nil
	default:
		return "", fmt.Errorf("openpgp: unknown algorithm %q (want rsa2048, rsa3072, rsa4096, nistp256, nistp384, nistp521, ed25519, or cv25519)", s)
	}
}

var (
	oidBytesP256    = []byte{0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07}
	oidBytesP384    = []byte{0x2B, 0x81, 0x04, 0x00, 0x22}
	oidBytesP521    = []byte{0x2B, 0x81, 0x04, 0x00, 0x23}
	oidBytesEd25519 = []byte{0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01}
	oidBytesCv25519 = []byte{0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01}
)

func algorithmAttributes(slot KeySlot, alg Algorithm) ([]byte, error) {
	switch alg {
	case AlgRSA2048:
		return []byte{0x01, 0x08, 0x00, 0x00, 0x20, 0x01}, nil
	case AlgRSA3072:
		return []byte{0x01, 0x0C, 0x00, 0x00, 0x20, 0x01}, nil
	case AlgRSA4096:
		return []byte{0x01, 0x10, 0x00, 0x00, 0x20, 0x01}, nil
	case AlgP256:
		if slot == SlotDecryption {
			return append([]byte{0x12}, oidBytesP256...), nil
		}
		return append([]byte{0x13}, oidBytesP256...), nil
	case AlgP384:
		if slot == SlotDecryption {
			return append([]byte{0x12}, oidBytesP384...), nil
		}
		return append([]byte{0x13}, oidBytesP384...), nil
	case AlgP521:
		if slot == SlotDecryption {
			return append([]byte{0x12}, oidBytesP521...), nil
		}
		return append([]byte{0x13}, oidBytesP521...), nil
	case AlgEd25519:
		return append([]byte{0x16}, oidBytesEd25519...), nil
	case AlgCv25519:
		return append([]byte{0x12}, oidBytesCv25519...), nil
	default:
		return nil, fmt.Errorf("openpgp: unsupported algorithm %q", alg)
	}
}

func parseAlgorithmAttributes(raw []byte) Algorithm {
	if len(raw) == 0 {
		return ""
	}
	switch raw[0] {
	case 0x01: // RSA
		if len(raw) >= 3 {
			bits := binary.BigEndian.Uint16(raw[1:3])
			switch bits {
			case 2048:
				return AlgRSA2048
			case 3072:
				return AlgRSA3072
			case 4096:
				return AlgRSA4096
			default:
				return Algorithm(fmt.Sprintf("rsa%d", bits))
			}
		}
	case 0x12, 0x13, 0x16: // ECDH, ECDSA, EdDSA
		oid := raw[1:]
		if len(oid) > 0 && oid[len(oid)-1] == 0xFF {
			oid = oid[:len(oid)-1]
		}
		switch {
		case bytes.Equal(oid, oidBytesP256):
			return AlgP256
		case bytes.Equal(oid, oidBytesP384):
			return AlgP384
		case bytes.Equal(oid, oidBytesP521):
			return AlgP521
		case bytes.Equal(oid, oidBytesEd25519):
			return AlgEd25519
		case bytes.Equal(oid, oidBytesCv25519):
			return AlgCv25519
		}
	}
	return Algorithm(fmt.Sprintf("alg(0x%02X)", raw[0]))
}

// Info summarizes the standard OpenPGP Smart Card state returned by [Card.Info].
type Info struct {
	AID              []byte
	OpenPGPVersion   string
	ManufacturerID   uint16
	Serial           uint32
	CardholderName   string
	PublicKeyURL     string
	ForceSig         bool
	PINRetries       int
	ResetCodeRetries int
	AdminPINRetries  int
	SignatureCount   uint32
	KDFEnabled       bool
	Algorithms       map[KeySlot]Algorithm
	Fingerprints     map[KeySlot][]byte
	KeyDates         map[KeySlot]time.Time
}

// Card is an active standard OpenPGP Smart Card 3.4 session over ISO/IEC 7816-4.
type Card struct {
	ch  *iso7816.Channel
	aid []byte
}

// Select selects the OpenPGP Smart Card application on t and reads its full AID.
func Select(ctx context.Context, t iso7816.Transmitter, opts ...iso7816.Option) (*Card, error) {
	ch := iso7816.NewChannel(t, opts...)
	if _, err := ch.Send(ctx, iso7816.Select(AIDPrefix)); err != nil {
		if errors.Is(err, iso7816.ErrFileNotFound) {
			return nil, fmt.Errorf("%w: OpenPGP applet not present", ErrNotFound)
		}
		return nil, fmt.Errorf("openpgp: select: %w", err)
	}
	c := &Card{ch: ch}
	if aid, err := c.GetData(ctx, DOAID); err == nil {
		c.aid = aid
	}
	return c, nil
}

// Channel returns the underlying ISO/IEC 7816-4 channel (useful for vendor
// extensions such as YubiKey OpenPGP commands).
func (c *Card) Channel() *iso7816.Channel { return c.ch }

// AID returns a copy of the 16-byte OpenPGP application identifier.
func (c *Card) AID() []byte { return bytes.Clone(c.aid) }

// Info reads Application Related Data (0x6E), Cardholder Data (0x65),
// Public Key URL (0x5F50), and KDF-DO (0xF9).
func (c *Card) Info(ctx context.Context) (*Info, error) {
	info := &Info{
		AID:          bytes.Clone(c.aid),
		Algorithms:   make(map[KeySlot]Algorithm, 3),
		Fingerprints: make(map[KeySlot][]byte, 3),
		KeyDates:     make(map[KeySlot]time.Time, 3),
	}
	if len(c.aid) >= 14 {
		info.OpenPGPVersion = fmt.Sprintf("%d.%d", c.aid[6], c.aid[7])
		info.ManufacturerID = binary.BigEndian.Uint16(c.aid[8:10])
		info.Serial = binary.BigEndian.Uint32(c.aid[10:14])
	}
	if appData, err := c.GetData(ctx, DOAppRelatedData); err == nil {
		parseAppRelatedData(info, appData)
	}
	if chData, err := c.GetData(ctx, DOCardholderData); err == nil {
		if nodes, err := decodeTLVs(chData); err == nil {
			for _, n := range nodes {
				if n.Tag == 0x5B {
					info.CardholderName = string(n.Value)
				}
			}
		}
	}
	if urlBytes, err := c.GetData(ctx, DOPublicKeyURL); err == nil {
		info.PublicKeyURL = string(urlBytes)
	}
	if kdfBytes, err := c.GetData(ctx, DOKDF); err == nil && len(kdfBytes) > 0 {
		if nodes, err := decodeTLVs(kdfBytes); err == nil {
			for _, n := range nodes {
				if n.Tag == 0x81 && len(n.Value) > 0 && n.Value[0] != 0 {
					info.KDFEnabled = true
				}
			}
		}
	}
	return info, nil
}

func parseAppRelatedData(info *Info, raw []byte) {
	nodes, err := decodeTLVs(raw)
	if err != nil {
		return
	}
	if len(nodes) == 1 && nodes[0].Tag == 0x6E {
		nodes, err = decodeTLVs(nodes[0].Value)
		if err != nil {
			return
		}
	}
	for _, n := range nodes {
		switch n.Tag {
		case 0x4F:
			if len(n.Value) >= 14 {
				info.AID = bytes.Clone(n.Value)
				info.OpenPGPVersion = fmt.Sprintf("%d.%d", n.Value[6], n.Value[7])
				info.ManufacturerID = binary.BigEndian.Uint16(n.Value[8:10])
				info.Serial = binary.BigEndian.Uint32(n.Value[10:14])
			}
		case 0x73:
			sub, err := decodeTLVs(n.Value)
			if err != nil {
				continue
			}
			for _, s := range sub {
				switch s.Tag {
				case 0xC1:
					info.Algorithms[SlotSignature] = parseAlgorithmAttributes(s.Value)
				case 0xC2:
					info.Algorithms[SlotDecryption] = parseAlgorithmAttributes(s.Value)
				case 0xC3:
					info.Algorithms[SlotAuthentication] = parseAlgorithmAttributes(s.Value)
				case 0xC4:
					if len(s.Value) >= 7 {
						info.ForceSig = s.Value[0] == 0x00
						info.PINRetries = int(s.Value[4])
						info.ResetCodeRetries = int(s.Value[5])
						info.AdminPINRetries = int(s.Value[6])
					}
				case 0xC5:
					if len(s.Value) >= 60 {
						info.Fingerprints[SlotSignature] = bytes.Clone(s.Value[0:20])
						info.Fingerprints[SlotDecryption] = bytes.Clone(s.Value[20:40])
						info.Fingerprints[SlotAuthentication] = bytes.Clone(s.Value[40:60])
					}
				case 0xCD:
					if len(s.Value) >= 12 {
						for i, sl := range []KeySlot{SlotSignature, SlotDecryption, SlotAuthentication} {
							ts := binary.BigEndian.Uint32(s.Value[i*4 : (i+1)*4])
							if ts > 0 {
								info.KeyDates[sl] = time.Unix(int64(ts), 0).UTC()
							}
						}
					}
				}
			}
		case 0x7A:
			if sub, err := decodeTLVs(n.Value); err == nil {
				for _, s := range sub {
					if s.Tag == 0x93 && len(s.Value) == 3 {
						info.SignatureCount = uint32(s.Value[0])<<16 | uint32(s.Value[1])<<8 | uint32(s.Value[2])
					}
				}
			}
		}
	}
}

// VerifyPIN verifies PW1Sign (0x81), PW1Other (0x82), or PW3Admin (0x83).
func (c *Card) VerifyPIN(ctx context.Context, pw PINType, pin []byte) error {
	if _, err := c.ch.Send(ctx, iso7816.Command{INS: insVerify, P2: byte(pw), Data: pin}); err != nil {
		return MapError("verify PIN", err)
	}
	return nil
}

// ChangePIN changes PW1 (0x81) or PW3 (0x83).
func (c *Card) ChangePIN(ctx context.Context, pw PINType, current, next []byte) error {
	data := make([]byte, len(current)+len(next))
	copy(data, current)
	copy(data[len(current):], next)
	defer clear(data)
	if _, err := c.ch.Send(ctx, iso7816.Command{INS: insChangeRefData, P2: byte(pw), Data: data}); err != nil {
		return MapError("change PIN", err)
	}
	return nil
}

// ResetRetryCounter unblocks and resets PW1 (0x81) using either a previously
// verified PW3Admin session (resetCode == nil, P1=0x02) or the Resetting Code
// (resetCode != nil, P1=0x00).
func (c *Card) ResetRetryCounter(ctx context.Context, resetCode, newPIN []byte) error {
	p1 := byte(0x02)
	data := bytes.Clone(newPIN)
	if len(resetCode) > 0 {
		p1 = 0x00
		data = make([]byte, len(resetCode)+len(newPIN))
		copy(data, resetCode)
		copy(data[len(resetCode):], newPIN)
	}
	defer clear(data)
	if _, err := c.ch.Send(ctx, iso7816.Command{INS: insResetRetry, P1: p1, P2: byte(PW1Sign), Data: data}); err != nil {
		return MapError("reset retry counter", err)
	}
	return nil
}

// SetForceSig controls whether PW1 must be entered before every signature (true)
// or cached for the session (false). Requires PW3Admin verification.
func (c *Card) SetForceSig(ctx context.Context, force bool) error {
	val := byte(0x01)
	if force {
		val = 0x00
	}
	return c.PutData(ctx, DOPWStatus, []byte{val})
}

// SetCardholderName sets the cardholder name DO (0x5B). Requires PW3Admin verification.
func (c *Card) SetCardholderName(ctx context.Context, name string) error {
	return c.PutData(ctx, DOCardholderName, []byte(name))
}

// SetPublicKeyURL sets the public key URL DO (0x5F50). Requires PW3Admin verification.
func (c *Card) SetPublicKeyURL(ctx context.Context, rawURL string) error {
	return c.PutData(ctx, DOPublicKeyURL, []byte(rawURL))
}

// SetAlgorithm sets the algorithm attributes for slot (RSA-2048/3072/4096,
// P-256/P-384/P-521, Ed25519, or Cv25519). Requires PW3Admin verification.
func (c *Card) SetAlgorithm(ctx context.Context, slot KeySlot, alg Algorithm) error {
	attrs, err := algorithmAttributes(slot, alg)
	if err != nil {
		return err
	}
	return c.PutData(ctx, slot.algTag(), attrs)
}

// GenerateKey generates a new asymmetric key pair in slot (requires PW3Admin
// verification) and returns its public key.
func (c *Card) GenerateKey(ctx context.Context, slot KeySlot) (crypto.PublicKey, error) {
	return c.generateOrReadKey(ctx, 0x80, slot)
}

// PublicKey reads the existing public key from slot without modifying it.
func (c *Card) PublicKey(ctx context.Context, slot KeySlot) (crypto.PublicKey, error) {
	return c.generateOrReadKey(ctx, 0x81, slot)
}

func (c *Card) generateOrReadKey(ctx context.Context, p1 byte, slot KeySlot) (crypto.PublicKey, error) {
	crt := slot.crt()
	if crt == nil {
		return nil, fmt.Errorf("openpgp: invalid slot %v", slot)
	}
	resp, err := c.ch.Send(ctx, iso7816.Command{INS: insGenerateKeyPair, P1: p1, P2: 0x00, Data: crt, Ne: iso7816.MaxNe})
	if err != nil {
		return nil, MapError("generate/read key", err)
	}
	info, _ := c.Info(ctx)
	var alg Algorithm
	if info != nil {
		alg = info.Algorithms[slot]
	}
	return parsePublicKeyDO(resp.Data, alg)
}

// Sign computes a digital signature with the Signature key (PSO: CDS, 0x2A 9E 9A).
// Requires PW1Sign verification.
func (c *Card) Sign(ctx context.Context, digest []byte) ([]byte, error) {
	resp, err := c.ch.Send(ctx, iso7816.Command{INS: insPSO, P1: 0x9E, P2: 0x9A, Data: digest, Ne: iso7816.MaxNe})
	if err != nil {
		return nil, MapError("sign", err)
	}
	return resp.Data, nil
}

// Decrypt performs PSO: DECIPHER (0x2A 80 86) with the Decryption key
// (RSA decryption or ECDH shared secret). Requires PW1Other verification.
func (c *Card) Decrypt(ctx context.Context, payload []byte) ([]byte, error) {
	resp, err := c.ch.Send(ctx, iso7816.Command{INS: insPSO, P1: 0x80, P2: 0x86, Data: payload, Ne: iso7816.MaxNe})
	if err != nil {
		return nil, MapError("decrypt", err)
	}
	return resp.Data, nil
}

// Authenticate signs data using the Authentication key (INTERNAL AUTHENTICATE, 0x88).
// Requires PW1Other verification.
func (c *Card) Authenticate(ctx context.Context, data []byte) ([]byte, error) {
	resp, err := c.ch.Send(ctx, iso7816.Command{INS: insInternalAuth, Data: data, Ne: iso7816.MaxNe})
	if err != nil {
		return nil, MapError("authenticate", err)
	}
	return resp.Data, nil
}

// Reset factory-resets the OpenPGP applet via TERMINATE DF (0xE6) + ACTIVATE FILE (0x44).
func (c *Card) Reset(ctx context.Context) error {
	if _, err := c.ch.Send(ctx, iso7816.Command{INS: insTerminateDF}); err != nil {
		return MapError("terminate DF", err)
	}
	if _, err := c.ch.Send(ctx, iso7816.Command{INS: insActivateFile}); err != nil {
		return MapError("activate file", err)
	}
	return nil
}

// GetData reads a raw OpenPGP Data Object by 1- or 2-byte tag (INS 0xCA).
func (c *Card) GetData(ctx context.Context, tag uint16) ([]byte, error) {
	resp, err := c.ch.Send(ctx, iso7816.Command{
		INS: insGetData,
		P1:  byte(tag >> 8),
		P2:  byte(tag),
		Ne:  iso7816.MaxNe,
	})
	if err != nil {
		return nil, MapError(fmt.Sprintf("get data 0x%04X", tag), err)
	}
	return resp.Data, nil
}

// PutData writes a raw OpenPGP Data Object by 1- or 2-byte tag (INS 0xDA).
func (c *Card) PutData(ctx context.Context, tag uint16, value []byte) error {
	if _, err := c.ch.Send(ctx, iso7816.Command{
		INS:  insPutData,
		P1:   byte(tag >> 8),
		P2:   byte(tag),
		Data: value,
	}); err != nil {
		return MapError(fmt.Sprintf("put data 0x%04X", tag), err)
	}
	return nil
}

// MapError maps ISO 7816-4 status words to OpenPGP sentinel errors.
func MapError(op string, err error) error {
	if status, ok := errors.AsType[iso7816.Status](err); ok {
		switch {
		case status == 0x6982:
			return ErrAuthRequired
		case status == 0x6983:
			return ErrPINBlocked
		case status.SW1() == 0x63:
			return ErrWrongPIN
		case status == 0x6A82 || status == 0x6A88:
			return ErrNotFound
		}
	}
	return fmt.Errorf("openpgp: %s: %w", op, err)
}

func decodeTLVs(b []byte) ([]tlv.TLV, error) {
	var out []tlv.TLV
	for n, err := range tlv.All(b) {
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

func parsePublicKeyDO(raw []byte, alg Algorithm) (crypto.PublicKey, error) {
	nodes, err := decodeTLVs(raw)
	if err != nil {
		return nil, fmt.Errorf("openpgp: decode public key DO: %w", err)
	}
	if len(nodes) == 1 && nodes[0].Tag == 0x7F49 {
		nodes, err = decodeTLVs(nodes[0].Value)
		if err != nil {
			return nil, fmt.Errorf("openpgp: decode 7F49: %w", err)
		}
	}
	var mod, exp, ecPoint []byte
	for _, n := range nodes {
		switch n.Tag {
		case 0x81:
			mod = n.Value
		case 0x82:
			exp = n.Value
		case 0x86:
			ecPoint = n.Value
		}
	}
	if len(mod) > 0 && len(exp) > 0 {
		e := new(big.Int).SetBytes(exp)
		return &rsa.PublicKey{N: new(big.Int).SetBytes(mod), E: int(e.Int64())}, nil
	}
	if len(ecPoint) > 0 {
		switch alg {
		case AlgEd25519:
			if len(ecPoint) != ed25519.PublicKeySize {
				return nil, fmt.Errorf("openpgp: invalid Ed25519 public key length %d", len(ecPoint))
			}
			return ed25519.PublicKey(bytes.Clone(ecPoint)), nil
		case AlgCv25519:
			return ecdh.X25519().NewPublicKey(ecPoint)
		}
		var curve elliptic.Curve
		switch len(ecPoint) {
		case 65:
			curve = elliptic.P256()
		case 97:
			curve = elliptic.P384()
		case 133:
			curve = elliptic.P521()
		case 32:
			return ed25519.PublicKey(bytes.Clone(ecPoint)), nil
		default:
			return nil, fmt.Errorf("openpgp: unsupported EC point length %d", len(ecPoint))
		}
		coordLen := (len(ecPoint) - 1) / 2
		return &ecdsa.PublicKey{
			Curve: curve,
			X:     new(big.Int).SetBytes(ecPoint[1 : 1+coordLen]),
			Y:     new(big.Int).SetBytes(ecPoint[1+coordLen:]),
		}, nil
	}
	return nil, errors.New("openpgp: missing public key fields in 7F49")
}
