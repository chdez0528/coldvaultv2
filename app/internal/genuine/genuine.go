// Package genuine tells a real ColdVault from a copy. At the factory the maker
// signs each device's identity key, which its security chip made and never gives
// out. The device proves it holds that key by signing fresh random bytes.
package genuine

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
)

// The maker's public key.
//
//go:embed maker.pub
var makerHex string

const Size = 138 // before the signature

// DevKey certifies test boards. It is public, so anybody can certify with it:
// the app never calls such a device genuine and always shows a warning.
func DevKey() ed25519.PrivateKey {
	s := sha256.Sum256([]byte("ColdVault development certificate key, public on purpose"))
	return ed25519.NewKeyFromSeed(s[:])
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

// Certify signs a device's identity. reply is the device's answer to nonce.
func Certify(k ed25519.PrivateKey, reply, nonce []byte) ([]byte, error) {
	if err := holds(reply, nonce); err != nil {
		return nil, err
	}
	return ed25519.Sign(k, digest("ColdVault device v1", reply[:8], reply[8:73])), nil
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
// device claims something it cannot prove.
func Check(maker ed25519.PublicKey, reply, nonce []byte) (string, error) {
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
	return "genuine", nil
}
