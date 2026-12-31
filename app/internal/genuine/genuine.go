// Package genuine tells a real ColdVault from a copy. At the factory the maker
// signs each device's identity key, which its security chip made and never gives
// out. The device proves it holds that key by signing fresh random bytes.
package genuine

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"

	"coldvault/app/internal/slh"
)

// The maker's public key.
//
//go:embed maker.pub
var makerHex string

// The maker's quantum-safe public key, or "none yet": then no device is genuine.
//
//go:embed maker-slh.pub
var makerSLHHex string

const Size = 138 // before the signature

// DevKey certifies test boards. It is public, so anybody can certify with it:
// the app never calls such a device genuine and always shows a warning.
func DevKey() ed25519.PrivateKey {
	s := sha256.Sum256([]byte("ColdVault development certificate key, public on purpose"))
	return ed25519.NewKeyFromSeed(s[:])
}
func DevKeySLH() *slh.Private {
	return slh.DevKey("ColdVault development SLH-DSA certificate key, public on purpose")
}

// MakerSLH returns nil while the maker has not made that key.
func MakerSLH() []byte {
	b, err := hex.DecodeString(strings.TrimSpace(makerSLHHex))
	if err != nil || len(b) != slh.KeySize {
		return nil
	}
	return b
}
func Maker() ed25519.PublicKey {
	b, err := hex.DecodeString(strings.TrimSpace(makerHex))
	if err != nil || len(b) != ed25519.PublicKeySize {
		panic("genuine: unusable maker.pub")
	}
	return b
}

func digest(tag string, a, b []byte) []byte {
	h := sha256.New()
	h.Write([]byte(tag))
	h.Write(a)
	h.Write(b)
	return h.Sum(nil)
}

// Certify signs a device's identity twice. reply is the device's answer to nonce.
func Certify(k ed25519.PrivateKey, k2 *slh.Private, reply, nonce []byte) (cert, slhCert []byte, err error) {
	if err := holds(reply, nonce); err != nil {
		return nil, nil, err
	}
	d := digest("ColdVault device v1", reply[:8], reply[8:73])
	slhCert, err = k2.Sign(slh.Device, d)
	return ed25519.Sign(k, d), slhCert, err
}

// holds checks that the device has the private half of the key it names.
func holds(r, nonce []byte) error {
	bad := errors.New("the device could not prove its identity")
	if len(r) <= Size || len(nonce) != 32 || r[8] != 4 {
		return bad
	}
	x, y := new(big.Int).SetBytes(r[9:41]), new(big.Int).SetBytes(r[41:73])
	if !elliptic.P256().IsOnCurve(x, y) ||
		!ecdsa.VerifyASN1(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, digest("ColdVault genuine check v1", r[:8], nonce), r[Size:]) {
		return bad
	}
	return nil
}

// Check returns "genuine", "development" or "uncertified". An error means the
// device claims something it cannot prove. A genuine device needs both of the
// maker's certificates; second reads the SLH-DSA one, and only if it matters.
func Check(maker ed25519.PublicKey, makerSLH, reply, nonce []byte, second func() ([]byte, error)) (string, error) {
	if err := holds(reply, nonce); err != nil {
		return "", err
	}
	if reply[73] == 0 {
		return "uncertified", nil
	}
	d, dev := digest("ColdVault device v1", reply[:8], reply[8:73]), DevKey().Public().(ed25519.PublicKey)
	if ed25519.Verify(dev, d, reply[74:Size]) { // first, so that this key never counts as the maker's
		return "development", nil
	}
	if !ed25519.Verify(maker, d, reply[74:Size]) {
		return "", errors.New("the certificate in this device was not made by ColdVault")
	}
	c, err := second()
	if err != nil {
		return "", err
	}
	if makerSLH == nil || bytes.Equal(makerSLH, DevKeySLH().Public()) || !slh.Verify(makerSLH, slh.Device, d, c) {
		return "", errors.New("the quantum-safe certificate in this device was not made by ColdVault")
	}
	return "genuine", nil
}
