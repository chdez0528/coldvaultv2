package chain

import (
	"encoding/hex"
	"testing"
)

func TestVectors(t *testing.T) {
	h := Keccak256(nil)
	if hex.EncodeToString(h[:]) != "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470" {
		t.Fatal("keccak")
	}
	for _, n := range []*Eth{NewEth("", 1, Token{Address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"}, Token{Address: "0xdAC17F958D2ee523a2206206994597C13D831ec7"},
		Token{Address: "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238"})} {
		for _, k := range n.Tokens {
			if a, _, err := EthAddress(k.Address); err != nil || a != k.Address {
				t.Fatal(k.Address, err)
			}
		}
	}
	for in, want := range map[string]string{"1": "1000000", "0.5": "500000", ".25": "250000", "1.100000000": "1100000"} {
		if n, err := ParseUnits(in, 6); err != nil || n.String() != want {
			t.Fatal(in, n, err)
		}
	}
	for _, bad := range []string{"", ".", "1.", "0", "1,5", "+1", "0x10", "1.2.3", "0.0000001"} {
		if _, err := ParseUnits(bad, 6); err == nil {
			t.Fatal("accepted ", bad)
		}
	}
	if k, err := Key32("11111111111111111111111111111111"); err != nil || k != [32]byte{} {
		t.Fatal(err)
	}
}
