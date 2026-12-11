// Package openpgptest provides an in-memory virtual OpenPGP Smart Card 3.4
// emulator for hardware-free testing over ISO/IEC 7816-4 and pcsctest.
package openpgptest

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"math/big"
	"sync"
	"time"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"
	"github.com/smartcard-go/openpgp"
)

type keyEntry struct {
	algAttr []byte
	priv    crypto.PrivateKey
	pubDO   []byte
	created time.Time
}

// Card is an in-memory OpenPGP Smart Card 3.4 emulator safe for concurrent use.
type Card struct {
	mu             sync.Mutex
	selected       bool
	manufacturerID uint16
	serial         uint32
	pw1            []byte
	pw3            []byte
	rc             []byte
	pw1Retries     byte
	rcRetries      byte
	pw3Retries     byte
	pw1Max         byte
	rcMax          byte
	pw3Max         byte
	pw1SignOK      bool
	pw1OtherOK     bool
	pw3OK          bool
	forceSig       bool
	sigCount       uint32
	cardholderName string
	publicKeyURL   string
	keys           map[openpgp.KeySlot]*keyEntry
	chaining       bool
	chainCmd       iso7816.Command
}

// NewCard returns a virtual OpenPGP Smart Card 3.4 with default User PIN
// ("123456") and Admin PIN ("12345678").
func NewCard() *Card {
	c := &Card{
		manufacturerID: 0x0005, // ZeitControl / generic OpenPGP test ID
		serial:         0x01020304,
	}
	c.resetLocked()
	return c
}

func (c *Card) resetLocked() {
	rsa2048 := []byte{0x01, 0x08, 0x00, 0x00, 0x20, 0x01}
	c.pw1 = []byte("123456")
	c.pw3 = []byte("12345678")
	c.rc = nil
	c.pw1Retries, c.rcRetries, c.pw3Retries = 3, 0, 3
	c.pw1Max, c.rcMax, c.pw3Max = 3, 3, 3
	c.pw1SignOK, c.pw1OtherOK, c.pw3OK = false, false, false
	c.forceSig = true
	c.sigCount = 0
	c.cardholderName = ""
	c.publicKeyURL = ""
	c.keys = map[openpgp.KeySlot]*keyEntry{
		openpgp.SlotSignature:      {algAttr: bytes.Clone(rsa2048)},
		openpgp.SlotDecryption:     {algAttr: bytes.Clone(rsa2048)},
		openpgp.SlotAuthentication: {algAttr: bytes.Clone(rsa2048)},
	}
}

// SetManufacturerID sets the 2-byte manufacturer ID embedded in the AID.
func (c *Card) SetManufacturerID(id uint16) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.manufacturerID = id
}

// SetSerial sets the 4-byte serial number embedded in the AID.
func (c *Card) SetSerial(serial uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.serial = serial
}

// SetPINRetryLimits configures PW1/RC/PW3 retry counters (used by vendor wrappers).
func (c *Card) SetPINRetryLimits(pw1, rc, pw3 byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pw1Max, c.rcMax, c.pw3Max = pw1, rc, pw3
	c.pw1Retries, c.rcRetries, c.pw3Retries = pw1, rc, pw3
}

// AdminVerified reports whether PW3 (Admin PIN) is currently verified.
func (c *Card) AdminVerified() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pw3OK
}

// PrivateKey returns the generated private key in slot (if any), useful for
// vendor attestation emulators such as yktest.
func (c *Card) PrivateKey(slot openpgp.KeySlot) crypto.PrivateKey {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.keys[slot]; e != nil {
		return e.priv
	}
	return nil
}

// Transmit implements iso7816.Transmitter.
func (c *Card) Transmit(_ context.Context, raw []byte) ([]byte, error) {
	return c.Respond(raw)
}

// Respond handles a single raw ISO/IEC 7816-4 APDU (suitable for pcsctest.Card.Respond).
func (c *Card) Respond(raw []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	cmd, err := iso7816.ParseCommand(raw)
	if err != nil {
		return sw(0x6F00), nil
	}
	if cmd.INS == 0xA4 && cmd.P1 == 0x04 {
		c.chaining = false
		if bytes.HasPrefix(cmd.Data, openpgp.AIDPrefix) {
			c.selected = true
			return sw(0x9000), nil
		}
		c.selected = false
		return sw(0x6A82), nil
	}
	if !c.selected {
		return sw(0x6A82), nil
	}
	if c.chaining {
		c.chainCmd.Data = append(c.chainCmd.Data, cmd.Data...)
		if cmd.CLA&0x10 != 0 {
			return sw(0x9000), nil
		}
		c.chaining = false
		cmd = c.chainCmd
		cmd.CLA &^= 0x10
		return c.HandleCommand(cmd), nil
	}
	if cmd.CLA&0x10 != 0 {
		c.chaining = true
		c.chainCmd = cmd
		c.chainCmd.Data = bytes.Clone(cmd.Data)
		return sw(0x9000), nil
	}
	return c.HandleCommand(cmd), nil
}

// HandleCommand processes an already-parsed OpenPGP APDU (assuming the applet
// is selected), returning response data + SW1||SW2.
func (c *Card) HandleCommand(cmd iso7816.Command) []byte {
	switch cmd.INS {
	case 0x20: // VERIFY
		switch openpgp.PINType(cmd.P2) {
		case openpgp.PW1Sign, openpgp.PW1Other:
			if c.pw1Retries == 0 {
				return sw(0x6983)
			}
			if !bytes.Equal(cmd.Data, c.pw1) {
				c.pw1Retries--
				return sw(0x63C0 | uint16(c.pw1Retries))
			}
			c.pw1Retries = c.pw1Max
			if openpgp.PINType(cmd.P2) == openpgp.PW1Sign {
				c.pw1SignOK = true
			} else {
				c.pw1OtherOK = true
			}
			return sw(0x9000)
		case openpgp.PW3Admin:
			if c.pw3Retries == 0 {
				return sw(0x6983)
			}
			if !bytes.Equal(cmd.Data, c.pw3) {
				c.pw3Retries--
				return sw(0x63C0 | uint16(c.pw3Retries))
			}
			c.pw3Retries = c.pw3Max
			c.pw3OK = true
			return sw(0x9000)
		}
		return sw(0x6A86)

	case 0x24: // CHANGE REFERENCE DATA
		switch openpgp.PINType(cmd.P2) {
		case openpgp.PW1Sign:
			if !bytes.HasPrefix(cmd.Data, c.pw1) {
				return sw(0x63C0 | uint16(c.pw1Retries))
			}
			c.pw1 = bytes.Clone(cmd.Data[len(c.pw1):])
			return sw(0x9000)
		case openpgp.PW3Admin:
			if !bytes.HasPrefix(cmd.Data, c.pw3) {
				return sw(0x63C0 | uint16(c.pw3Retries))
			}
			c.pw3 = bytes.Clone(cmd.Data[len(c.pw3):])
			return sw(0x9000)
		}
		return sw(0x6A86)

	case 0x2C: // RESET RETRY COUNTER
		if openpgp.PINType(cmd.P2) != openpgp.PW1Sign {
			return sw(0x6A86)
		}
		switch cmd.P1 {
		case 0x02: // Admin verified
			if !c.pw3OK {
				return sw(0x6982)
			}
			c.pw1 = bytes.Clone(cmd.Data)
			c.pw1Retries = c.pw1Max
			return sw(0x9000)
		case 0x00: // Reset code + new PIN
			if len(c.rc) == 0 || !bytes.HasPrefix(cmd.Data, c.rc) {
				if c.rcRetries > 0 {
					c.rcRetries--
				}
				return sw(0x63C0 | uint16(c.rcRetries))
			}
			c.pw1 = bytes.Clone(cmd.Data[len(c.rc):])
			c.pw1Retries = c.pw1Max
			return sw(0x9000)
		}
		return sw(0x6A86)

	case 0xCA: // GET DATA
		return c.handleGetData(uint16(cmd.P1)<<8 | uint16(cmd.P2))

	case 0xDA: // PUT DATA
		if !c.pw3OK {
			return sw(0x6982)
		}
		return c.handlePutData(uint16(cmd.P1)<<8|uint16(cmd.P2), cmd.Data)

	case 0x47: // GENERATE ASYMMETRIC KEY PAIR / READ PUBLIC KEY
		slot, ok := slotFromCRT(cmd.Data)
		if !ok {
			return sw(0x6A80)
		}
		entry := c.keys[slot]
		if cmd.P1 == 0x81 {
			if len(entry.pubDO) == 0 {
				return sw(0x6A88)
			}
			return okResp(entry.pubDO)
		}
		if cmd.P1 != 0x80 {
			return sw(0x6A86)
		}
		if !c.pw3OK {
			return sw(0x6982)
		}
		if err := generateKey(entry); err != nil {
			return sw(0x6F00)
		}
		return okResp(entry.pubDO)

	case 0x2A: // PSO
		switch {
		case cmd.P1 == 0x9E && cmd.P2 == 0x9A: // CDS
			if !c.pw1SignOK {
				return sw(0x6982)
			}
			if c.forceSig {
				c.pw1SignOK = false
			}
			sig, err := signKey(c.keys[openpgp.SlotSignature], cmd.Data)
			if err != nil {
				return sw(0x6A88)
			}
			c.sigCount++
			return okResp(sig)
		case cmd.P1 == 0x80 && cmd.P2 == 0x86: // DECIPHER
			if !c.pw1OtherOK {
				return sw(0x6982)
			}
			plain, err := decryptKey(c.keys[openpgp.SlotDecryption], cmd.Data)
			if err != nil {
				return sw(0x6A80)
			}
			return okResp(plain)
		}
		return sw(0x6A86)

	case 0x88: // INTERNAL AUTHENTICATE
		if !c.pw1OtherOK {
			return sw(0x6982)
		}
		sig, err := signKey(c.keys[openpgp.SlotAuthentication], cmd.Data)
		if err != nil {
			return sw(0x6A88)
		}
		return okResp(sig)

	case 0xE6: // TERMINATE DF
		return sw(0x9000)

	case 0x44: // ACTIVATE FILE
		c.resetLocked()
		return sw(0x9000)
	}
	return sw(0x6D00)
}

func (c *Card) aidBytes() []byte {
	aid := make([]byte, 16)
	copy(aid[0:6], openpgp.AIDPrefix)
	aid[6] = 3 // OpenPGP 3.4
	aid[7] = 4
	binary.BigEndian.PutUint16(aid[8:10], c.manufacturerID)
	binary.BigEndian.PutUint32(aid[10:14], c.serial)
	return aid
}

func (c *Card) handleGetData(tag uint16) []byte {
	switch tag {
	case openpgp.DOAID:
		return okResp(c.aidBytes())
	case openpgp.DOCardholderData:
		return okResp(tlv.Append(nil, 0x5B, []byte(c.cardholderName)))
	case openpgp.DOPublicKeyURL:
		return okResp([]byte(c.publicKeyURL))
	case openpgp.DOKDF:
		return okResp(tlv.Append(nil, 0x81, []byte{0x00}))
	case openpgp.DOAppRelatedData:
		pwStatus := byte(0x01)
		if c.forceSig {
			pwStatus = 0x00
		}
		c4 := []byte{pwStatus, 127, 127, 127, c.pw1Retries, c.rcRetries, c.pw3Retries}
		var ts [12]byte
		for i, sl := range []openpgp.KeySlot{openpgp.SlotSignature, openpgp.SlotDecryption, openpgp.SlotAuthentication} {
			if !c.keys[sl].created.IsZero() {
				binary.BigEndian.PutUint32(ts[i*4:(i+1)*4], uint32(c.keys[sl].created.Unix()))
			}
		}
		disc := bytes.Join([][]byte{
			tlv.Append(nil, 0xC1, c.keys[openpgp.SlotSignature].algAttr),
			tlv.Append(nil, 0xC2, c.keys[openpgp.SlotDecryption].algAttr),
			tlv.Append(nil, 0xC3, c.keys[openpgp.SlotAuthentication].algAttr),
			tlv.Append(nil, 0xC4, c4),
			tlv.Append(nil, 0xCD, ts[:]),
		}, nil)
		sc := []byte{byte(c.sigCount >> 16), byte(c.sigCount >> 8), byte(c.sigCount)}
		inner := bytes.Join([][]byte{
			tlv.Append(nil, 0x4F, c.aidBytes()),
			tlv.Append(nil, 0x73, disc),
			tlv.Append(nil, 0x7A, tlv.Append(nil, 0x93, sc)),
		}, nil)
		return okResp(tlv.Append(nil, 0x6E, inner))
	}
	return sw(0x6A88)
}

func (c *Card) handlePutData(tag uint16, data []byte) []byte {
	switch tag {
	case openpgp.DOCardholderName:
		c.cardholderName = string(data)
	case openpgp.DOPublicKeyURL:
		c.publicKeyURL = string(data)
	case openpgp.DOPWStatus:
		if len(data) >= 1 {
			c.forceSig = data[0] == 0x00
		}
	case openpgp.DOResetCode:
		c.rc = bytes.Clone(data)
		c.rcRetries = 3
	case openpgp.DOAlgSig:
		c.keys[openpgp.SlotSignature].algAttr = bytes.Clone(data)
	case openpgp.DOAlgDec:
		c.keys[openpgp.SlotDecryption].algAttr = bytes.Clone(data)
	case openpgp.DOAlgAut:
		c.keys[openpgp.SlotAuthentication].algAttr = bytes.Clone(data)
	default:
		return sw(0x6A88)
	}
	return sw(0x9000)
}

func slotFromCRT(data []byte) (openpgp.KeySlot, bool) {
	if len(data) < 1 {
		return 0, false
	}
	switch data[0] {
	case 0xB6:
		return openpgp.SlotSignature, true
	case 0xB8:
		return openpgp.SlotDecryption, true
	case 0xA4:
		return openpgp.SlotAuthentication, true
	default:
		return 0, false
	}
}

func generateKey(entry *keyEntry) error {
	entry.created = time.Now().UTC()
	if len(entry.algAttr) == 0 || entry.algAttr[0] == 0x01 {
		bits := 2048
		if len(entry.algAttr) >= 3 {
			bits = int(binary.BigEndian.Uint16(entry.algAttr[1:3]))
		}
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			return err
		}
		entry.priv = k
		eBytes := big.NewInt(int64(k.PublicKey.E)).Bytes()
		inner := append(tlv.Append(nil, 0x81, k.PublicKey.N.Bytes()), tlv.Append(nil, 0x82, eBytes)...)
		entry.pubDO = tlv.Append(nil, 0x7F49, inner)
		return nil
	}
	oid := entry.algAttr[1:]
	switch {
	case bytes.Equal(oid, []byte{0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01}):
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		entry.priv = priv
		entry.pubDO = tlv.Append(nil, 0x7F49, tlv.Append(nil, 0x86, pub))
		return nil
	case bytes.Equal(oid, []byte{0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01}):
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		entry.priv = priv
		entry.pubDO = tlv.Append(nil, 0x7F49, tlv.Append(nil, 0x86, priv.PublicKey().Bytes()))
		return nil
	default:
		curve := elliptic.P256()
		if bytes.Equal(oid, []byte{0x2B, 0x81, 0x04, 0x00, 0x22}) {
			curve = elliptic.P384()
		} else if bytes.Equal(oid, []byte{0x2B, 0x81, 0x04, 0x00, 0x23}) {
			curve = elliptic.P521()
		}
		priv, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			return err
		}
		entry.priv = priv
		ecdhKey, err := priv.ECDH()
		if err != nil {
			return err
		}
		entry.pubDO = tlv.Append(nil, 0x7F49, tlv.Append(nil, 0x86, ecdhKey.PublicKey().Bytes()))
		return nil
	}
}

func signKey(entry *keyEntry, data []byte) ([]byte, error) {
	if entry == nil || entry.priv == nil {
		return nil, iso7816.ErrFileNotFound
	}
	switch k := entry.priv.(type) {
	case ed25519.PrivateKey:
		return ed25519.Sign(k, data), nil
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, k, data)
		if err != nil {
			return nil, err
		}
		n := (k.Curve.Params().BitSize + 7) / 8
		sig := make([]byte, 2*n)
		r.FillBytes(sig[:n])
		s.FillBytes(sig[n:])
		return sig, nil
	case *rsa.PrivateKey:
		return rsa.SignPKCS1v15(rand.Reader, k, 0, data)
	default:
		return nil, iso7816.ErrFileNotFound
	}
}

func decryptKey(entry *keyEntry, data []byte) ([]byte, error) {
	if entry == nil || entry.priv == nil {
		return nil, iso7816.ErrFileNotFound
	}
	switch k := entry.priv.(type) {
	case *ecdh.PrivateKey:
		// Cipher DO A6 -> 7F49 -> 86 (ephemeral public key).
		peerBytes := extractCipherPubKey(data)
		peer, err := k.Curve().NewPublicKey(peerBytes)
		if err != nil {
			return nil, err
		}
		return k.ECDH(peer)
	case *ecdsa.PrivateKey:
		ecdhPriv, err := k.ECDH()
		if err != nil {
			return nil, err
		}
		peer, err := ecdhPriv.Curve().NewPublicKey(extractCipherPubKey(data))
		if err != nil {
			return nil, err
		}
		return ecdhPriv.ECDH(peer)
	case *rsa.PrivateKey:
		if len(data) > 0 && data[0] == 0x00 {
			data = data[1:]
		}
		return rsa.DecryptPKCS1v15(rand.Reader, k, data)
	default:
		return nil, iso7816.ErrFileNotFound
	}
}

func extractCipherPubKey(data []byte) []byte {
	cur := data
	for _, want := range []tlv.Tag{0xA6, 0x7F49, 0x86} {
		for n, err := range tlv.All(cur) {
			if err != nil {
				return data
			}
			if n.Tag == want {
				cur = n.Value
				break
			}
		}
	}
	return cur
}

func sw(code uint16) []byte {
	return []byte{byte(code >> 8), byte(code)}
}

func okResp(data []byte) []byte {
	out := make([]byte, len(data)+2)
	copy(out, data)
	out[len(data)] = 0x90
	out[len(data)+1] = 0x00
	return out
}
