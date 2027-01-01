package wallet

import (
	"testing"

	"azael/core/internal/chain"
)

func TestReadCode(t *testing.T) {
	const e = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
	btc, eth := Asset{ID: "btc", Coin: "btc", Symbol: "BTC"}, Asset{ID: "eth", Coin: "eth", Symbol: "ETH"}
	usdc := Asset{ID: "sol:EPj", Coin: "alt", Symbol: "USDC"}
	sol, xrp := Asset{ID: "sol", Coin: "sol", Symbol: "SOL"}, Asset{ID: "xrp", Coin: "alt", Symbol: "XRP", Memo: "Destination tag"}
	kas, bch, ton := Asset{ID: "kas", Coin: "alt"}, Asset{ID: "bch", Coin: "btc"}, Asset{ID: "ton", Coin: "alt", Memo: "Comment"}
	base := Asset{ID: "base:0xabc", Coin: "eth", Symbol: "USDC"}
	net := map[string]*Evm{"eth": {Eth: chain.NewEth("", 1)}, "base:0xabc": {Eth: chain.NewEth("", 8453)}}
	for _, c := range []struct {
		a        Asset
		text     string
		to, m, n string // to is empty when the code must be refused
	}{
		{btc, " bc1qxyz\n", "bc1qxyz", "", ""},
		{btc, "bitcoin:bc1qxyz?amount=0.01&label=Shop%20A", "bc1qxyz", "", "0.01"},
		{btc, "BITCOIN:BC1QXYZ?AMOUNT=0.01", "BC1QXYZ", "", "0.01"},
		{btc, "bitcoin:bc1qxyz?amount=1e9", "", "", ""},
		{btc, "bitcoin:bc1qxyz?amount=1&amount=2", "", "", ""},
		{btc, "bitcoin:bc1qxyz?req-new=1", "", "", ""},
		{btc, "bitcoin:?lightning=ln1", "", "", ""},
		{btc, "litecoin:ltc1q", "", "", ""},
		{btc, "https://example.com/bc1q", "", "", ""},
		{btc, "javascript:alert(1)", "", "", ""},
		{btc, "send to me", "", "", ""},
		{btc, "", "", "", ""},
		{eth, e, e, "", ""},
		{eth, "ethereum:" + e, e, "", ""},
		{eth, "ethereum:pay-" + e + "@1", e, "", ""},
		{eth, "ethereum:" + e + "@137", "", "", ""},
		{eth, "ethereum:" + e + "/transfer?address=0x1&uint256=5", "", "", ""},
		{eth, "ethereum:" + e + "?value=1", "", "", ""},
		{base, "ethereum:" + e + "@8453", e, "", ""},
		{base, "ethereum:" + e + "@1", "", "", ""},
		{sol, "solana:Abc?amount=0.5&reference=x", "Abc", "", "0.5"},
		{sol, "solana:Abc?memo=7", "", "", ""}, // leaving the memo out could lose the money
		{sol, "solana:Abc?spl-token=EPj", "", "", ""},
		{usdc, "solana:Abc?spl-token=EPj&amount=5", "Abc", "", ""},
		{usdc, "solana:Abc?spl-token=Es9", "", "", ""},
		{xrp, "ripple:rAbc?dt=42&amount=5", "rAbc", "42", ""},
		{xrp, "xrp:rAbc?dt=42&memo=43", "", "", ""},
		{kas, "kaspa:qabc", "kaspa:qabc", "", ""},
		{bch, "bitcoincash:qabc", "qabc", "", ""},
		{ton, "ton://transfer/UQabc?amount=1000&text=hi", "UQabc", "hi", ""},
	} {
		r, err := readCode(c.a, net[c.a.ID], c.text)
		if c.to == "" {
			if err == nil {
				t.Errorf("%q was taken as %+v", c.text, r)
			}
			continue
		}
		if err != nil || *r != (Scanned{c.to, c.m, c.n}) {
			t.Errorf("%q: %+v %v", c.text, r, err)
		}
	}
}
