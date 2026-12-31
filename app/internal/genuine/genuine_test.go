package genuine

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"os"
	"regexp"
	"testing"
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
	pub, maker, _ := ed25519.GenerateKey(rand.Reader)
	_, thief, _ := ed25519.GenerateKey(rand.Reader)
	chip, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id, n1, n2 := []byte("device01"), make([]byte, 32), make([]byte, 32)
	rand.Read(n1)
	rand.Read(n2)
	want := func(name string, r, n []byte, state string) {
		t.Helper()
		s, err := Check(pub, r, n)
		if s != state || (err == nil) != (state != "") {
			t.Fatal(name, s, err)
		}
	}
	bare := answer(chip, id, n1, nil)
	want("before certification", bare, n1, "uncertified")
	cert, err := Certify(maker, bare, n1)
	if err != nil {
		t.Fatal(err)
	}
	good := answer(chip, id, n1, cert)
	want("genuine", good, n1, "genuine")
	want("recorded answer played again", good, n2, "")
	want("copied certificate, other chip", answer(other, id, n1, cert), n1, "")
	want("certificate moved to another device", answer(chip, []byte("device02"), n1, cert), n1, "")
	forged, _ := Certify(thief, bare, n1)
	want("someone else's certificate", answer(chip, id, n1, forged), n1, "")
	mixed := append([]byte{}, good...)
	copy(mixed[8:73], elliptic.Marshal(elliptic.P256(), other.X, other.Y))
	want("swapped key", mixed, n1, "")
	for i := range good {
		b := append([]byte{}, good...)
		b[i] ^= 1
		if s, err := Check(pub, b, n1); err == nil && s != "uncertified" {
			t.Fatal("accepted a changed byte ", i)
		}
	}
	want("cut off", good[:Size], n1, "")
	test, _ := Certify(DevKey(), bare, n1)
	want("test board", answer(chip, id, n1, test), n1, "development")
	want("test certificate, other chip", answer(other, id, n1, test), n1, "")
	want("test certificate moved to another device", answer(chip, []byte("device02"), n1, test), n1, "")
	if s, _ := Check(DevKey().Public().(ed25519.PublicKey), answer(chip, id, n1, must(Certify(DevKey(), bare, n1))), n1); s != "development" {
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
func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}
