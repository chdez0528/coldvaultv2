package chain

import (
	"encoding/hex"
	"testing"
)

func TestBtcVectors(t *testing.T) {
	for in, want := range map[string]string{"": "9c1185a5c5e9fc54612808977ee8f548b2258d31", "abc": "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc", "message digest": "5d0689ef49d2fae572b881b123a85ffa21595f36"} {
		if got := hex.EncodeToString(ripemd160([]byte(in))); got != want {
			t.Fatal(in, got)
		}
	}
	m, s := NewBtc("", false), NewBtc("", true)
	// BIP-173 and BIP-350 examples, and one of each old kind
	for a, want := range map[string]string{
		"BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4":                     "0014751e76e8199196d454941c45d1b3a323f1433bd6",
		"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0": "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
		"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa":                             "76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac",
		"3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy":                             "a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb87",
	} {
		if b, err := m.Script(a); err != nil || hex.EncodeToString(b) != want {
			t.Fatal(a, hex.EncodeToString(b), err)
		}
		if _, err := s.Script(a); err == nil {
			t.Fatal("main network address accepted on the test network")
		}
	}
	for _, a := range []string{"bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4", "bc1q0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",
		"BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL", "bc1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", "bc1gmk9yu", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb", "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "", "tb1q"} {
		if _, err := m.Script(a); err == nil {
			t.Fatal("accepted ", a)
		}
	}
	// the BIP-84 account of the published test phrase
	pub, _ := hex.DecodeString("02707a62fdacc26ea9b63b1c197906f56ee0180d0bcf1966e1a2da34f5f3a09a9b")
	code, _ := hex.DecodeString("4a53a0ab21b9dc95869c4e92a161194e03c0ef3ff5014ac692f433c4765490fc")
	a, err := m.Account(append(pub, code...))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []struct {
		c, i int
		addr string
	}{{0, 0, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"}, {0, 1, "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g"}, {1, 0, "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el"}} {
		if k, err := a.key(v.c, v.i); err != nil || k.addr != v.addr {
			t.Fatal(v, k.addr, err)
		}
	}
}
