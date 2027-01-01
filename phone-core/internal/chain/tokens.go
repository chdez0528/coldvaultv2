package chain

import (
	_ "embed"
	"encoding/json"
)

// Made by scripts/make-tokens.py together with the device's own table.
//
//go:embed tokens.json
var tokenJSON []byte

var tokens = func() map[int64][]Token {
	var l []struct {
		C       int64
		A, S, N string
		D       int
	}
	if err := json.Unmarshal(tokenJSON, &l); err != nil {
		panic(err)
	}
	m := map[int64][]Token{}
	for _, t := range l {
		a, _, err := EthAddress(t.A)
		if err != nil {
			panic(err)
		}
		m[t.C] = append(m[t.C], Token{Symbol: t.S, Address: a, Decimals: t.D, Name: t.N})
	}
	return m
}()

// NewEvm is a network with every token the device knows on it.
func NewEvm(url string, id int64, coin string) *Eth {
	e := NewEth(url, id, tokens[id]...)
	e.Coin, e.L1Fee = coin, id == 8453 || id == 10
	return e
}

// Tokens on Tron and Solana, by scripts/make-more-tokens.py.
//
//go:embed tokens2.json
var token2JSON []byte

var tokens2 = func() map[string][]Token {
	var l []struct {
		C, A, S, N string
		D          int
	}
	if err := json.Unmarshal(token2JSON, &l); err != nil {
		panic(err)
	}
	m := map[string][]Token{}
	for _, t := range l {
		m[t.C] = append(m[t.C], Token{Symbol: t.S, Address: t.A, Decimals: t.D, Name: t.N})
	}
	return m
}()
