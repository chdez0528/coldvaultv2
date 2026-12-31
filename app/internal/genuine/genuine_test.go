package genuine

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"os"
	"regexp"
	"testing"

	"coldvault/app/internal/slh"
)

func answer(k *ecdsa.PrivateKey, id, nonce, cert []byte) []byte {
	r := append(append([]byte{}, id...), elliptic.Marshal(elliptic.P256(), k.X, k.Y)...)
	if cert == nil {
		r = append(append(r, 0), make([]byte, 64)...)
	} else {
		r = append(append(r, 1), cert...)
	}
	s, _ := ecdsa.SignASN1(rand.Reader, k, digest("ColdVault genuine check v1", id, nonce))
	return append(r, s...)
}

func TestGenuine(t *testing.T) {
	maker2, _ := slh.NewKey()
	thief2, _ := slh.NewKey()
	var held []byte // the SLH-DSA certificate in the device
	read := func() ([]byte, error) { return held, nil }
	pub, maker, _ := ed25519.GenerateKey(rand.Reader)
	_, thief, _ := ed25519.GenerateKey(rand.Reader)
	chip, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id, n1, n2 := []byte("device01"), make([]byte, 32), make([]byte, 32)
	rand.Read(n1)
	rand.Read(n2)
	want := func(name string, r, n []byte, state string) {
		t.Helper()
		s, err := Check(pub, maker2.Public(), r, n, read)
		if s != state || (err == nil) != (state != "") {
			t.Fatal(name, s, err)
		}
	}
	bare := answer(chip, id, n1, nil)
	want("before certification", bare, n1, "uncertified")
	cert, held2, err := Certify(maker, maker2, bare, n1)
	held = held2
	if err != nil {
		t.Fatal(err)
	}
	good := answer(chip, id, n1, cert)
	want("genuine", good, n1, "genuine")
	want("recorded answer played again", good, n2, "")
	want("copied certificate, other chip", answer(other, id, n1, cert), n1, "")
	want("certificate moved to another device", answer(chip, []byte("device02"), n1, cert), n1, "")
	forged, forged2, _ := Certify(thief, thief2, bare, n1)
	want("someone else's certificate", answer(chip, id, n1, forged), n1, "")
	held = forged2
	want("only the Ed25519 certificate is the maker's", good, n1, "")
	held = bytes.Repeat([]byte{0xFF}, slh.Size)
	want("no SLH-DSA certificate", good, n1, "")
	held = append([]byte{}, held2...)
	held[5000] ^= 1
	want("changed SLH-DSA certificate", good, n1, "")
	held = held2
	want("genuine again", good, n1, "genuine")
	if s, err := Check(pub, nil, good, n1, read); s != "" || err == nil {
		t.Fatal("genuine without a maker's SLH-DSA key")
	}
	mixed := append([]byte{}, good...)
	copy(mixed[8:73], elliptic.Marshal(elliptic.P256(), other.X, other.Y))
	want("swapped key", mixed, n1, "")
	for i := range good {
		b := append([]byte{}, good...)
		b[i] ^= 1
		if s, err := Check(pub, maker2.Public(), b, n1, read); err == nil && s != "uncertified" {
			t.Fatal("accepted a changed byte ", i)
		}
	}
	want("cut off", good[:Size], n1, "")
	test, _, _ := Certify(DevKey(), DevKeySLH(), bare, n1)
	want("test board", answer(chip, id, n1, test), n1, "development")
	want("test certificate, other chip", answer(other, id, n1, test), n1, "")
	want("test certificate moved to another device", answer(chip, []byte("device02"), n1, test), n1, "")
	if s, _ := Check(DevKey().Public().(ed25519.PublicKey), DevKeySLH().Public(), answer(chip, id, n1, test), n1, read); s != "development" {
		t.Fatal("the public key must never count as genuine")
	}
}

// The app and the customer firmware must trust the same key, and never the public one.
func TestMakerKey(t *testing.T) {
	c, err := os.ReadFile("../../../firmware/keys/genuine_key.c")
	if err != nil {
		t.Fatal(err)
	}
	var k []byte
	for _, m := range regexp.MustCompile(`0x([0-9a-f]{2}),`).FindAllSubmatch(c, -1) {
		b, _ := hex.DecodeString(string(m[1]))
		k = append(k, b...)
	}
	if !Maker().Equal(ed25519.PublicKey(k)) {
		t.Fatal("maker.pub and genuine_key.c hold different keys")
	}
	if Maker().Equal(DevKey().Public()) {
		t.Fatal("maker.pub is the public development key")
	}
}

// The same for the SLH-DSA key, once the maker has made it.
func TestMakerKeySLH(t *testing.T) {
	c, err := os.ReadFile("../../../firmware/keys/genuine_slh_key.c")
	if os.IsNotExist(err) && MakerSLH() == nil {
		t.Skip("not made yet")
	}
	var k []byte
	for _, m := range regexp.MustCompile(`0x([0-9a-f]{2}),`).FindAllSubmatch(c, -1) {
		b, _ := hex.DecodeString(string(m[1]))
		k = append(k, b...)
	}
	if MakerSLH() == nil || !bytes.Equal(k, MakerSLH()) {
		t.Fatal("maker-slh.pub and genuine_slh_key.c hold different keys")
	}
	if bytes.Equal(k, DevKeySLH().Public()) {
		t.Fatal("maker-slh.pub is the public development key")
	}
}
