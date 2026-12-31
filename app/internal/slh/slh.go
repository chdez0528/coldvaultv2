// Package slh makes and checks SLH-DSA-SHA2-128s signatures (FIPS 205). They rest
// on SHA-256 alone, so a quantum computer that breaks Ed25519 does not break them.
// They are always used next to an Ed25519 signature, never in its place.
package slh

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/cloudflare/circl/sign/slhdsa"
	"golang.org/x/crypto/sha3"
)

const (
	KeySize  = 32   // public key
	Size     = 7856 // signature
	secret   = 64
	Firmware = "ColdVault firmware" // what a signature is for, see cv_image.h

	Device = "ColdVault device"

	mark = "slh-dsa-sha2-128s " // so that no other key file is taken for this one
)

type Private struct {
	k   slhdsa.PrivateKey
	dev bool
}

func NewKey() (*Private, error) {
	_, k, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128s)
	return &Private{k: k}, err
}

// DevKey is a key that anybody can make from its name. Public on purpose.
func DevKey(name string) *Private {
	x := sha3.NewShake256()
	x.Write([]byte(name))
	_, k, err := slhdsa.GenerateKey(x, slhdsa.SHA2_128s)
	if err != nil {
		panic(err)
	}
	return &Private{k, true}
}

// Text is the content of a private key file; Parse reads it back.
func (p *Private) Text() string {
	b, err := p.k.MarshalBinary()
	if err != nil {
		panic(err)
	}
	return mark + hex.EncodeToString(b) + "\n"
}
func Parse(text string) (*Private, error) {
	bad := errors.New("not a ColdVault quantum-safe key")
	h, ok := strings.CutPrefix(strings.TrimSpace(text), mark)
	b, err := hex.DecodeString(h)
	if !ok || err != nil || len(b) != secret {
		return nil, bad
	}
	p := &Private{k: slhdsa.PrivateKey{ID: slhdsa.SHA2_128s}}
	if p.k.UnmarshalBinary(b) != nil {
		return nil, bad
	}
	return p, nil
}

func (p *Private) Public() []byte {
	b, err := p.k.PublicKey().MarshalBinary()
	if err != nil {
		panic(err)
	}
	return b
}

// Sign checks its own result: a computing error must not leave the maker's computer.
func (p *Private) Sign(context string, msg []byte) ([]byte, error) {
	var s []byte
	var err error
	if p.dev { // the same bytes every time, so that development builds can be compared
		s, err = slhdsa.SignDeterministic(&p.k, slhdsa.NewMessage(msg), []byte(context))
	} else {
		s, err = slhdsa.SignRandomized(&p.k, rand.Reader, slhdsa.NewMessage(msg), []byte(context))
	}
	if err == nil && !Verify(p.Public(), context, msg, s) {
		err = errors.New("the quantum-safe signature came out wrong")
	}
	return s, err
}

func Verify(pub []byte, context string, msg, sig []byte) bool {
	k := slhdsa.PublicKey{ID: slhdsa.SHA2_128s}
	return len(pub) == KeySize && len(sig) == Size && k.UnmarshalBinary(pub) == nil &&
		slhdsa.Verify(&k, slhdsa.NewMessage(msg), sig, []byte(context))
}
