package wallet

import (
	"errors"
	"net/url"
	"strconv"
	"strings"

	"azael/core/internal/chain"
)

// Scanned is what a payment QR code asks for. The person still reviews all of it
// here and on the device.
type Scanned struct {
	To     string `json:"to"`
	Memo   string `json:"memo"`
	Amount string `json:"amount"`
}

// schemes: the coin that a code like "bitcoin:..." is for, by asset ID.
var schemes = map[string]string{"bitcoin": "btc", "litecoin": "ltc", "dogecoin": "doge", "bitcoincash": "bch", "zcash": "zec", "ethereum": "eth", "solana": "sol",
	"tron": "trx", "ripple": "xrp", "xrp": "xrp", "xrpl": "xrp", "ton": "ton", "algorand": "algo", "cosmos": "atom", "near": "near", "aptos": "apt", "sui": "sui", "tezos": "xtz", "filecoin": "fil", "kaspa": "kas"}

// inCoins: here "amount" is in whole coins. Elsewhere it may be in the smallest unit.
var inCoins = map[string]bool{"btc": true, "ltc": true, "doge": true, "bch": true, "zec": true, "sol": true, "kas": true}

var errScan = errors.New("this code does not hold an address")

// Scanned reads a QR code for the asset being sent. It refuses what it does not
// fully understand, because leaving something out can lose the money. Whether the
// address is valid is checked by Prepare.
func (s *Service) Scanned(asset, text string) (*Scanned, error) {
	s.mu.Lock()
	n, a, _, err := s.asset(asset)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	var evm *Evm
	if a.Coin == "eth" {
		evm, _ = n.find(a.ID)
	}
	return readCode(a, evm, text)
}

func readCode(a Asset, evm *Evm, text string) (*Scanned, error) {
	text = strings.TrimSpace(text)
	if text == "" || len(text) > 1000 || strings.ContainsAny(text, " \t\r\n") {
		return nil, errScan
	}
	scheme, rest, ok := strings.Cut(text, ":")
	if !ok {
		if strings.ContainsAny(text, "/?&=") {
			return nil, errScan
		}
		return &Scanned{To: text}, nil
	}
	net, token, isToken := strings.Cut(a.ID, ":")
	id := schemes[strings.ToLower(scheme)]
	switch {
	case id == "":
		return nil, errScan
	case id != net && !(id == "eth" && evm != nil):
		return nil, errors.New("this code is for another coin, not for " + a.Symbol + " on " + a.Network)
	}
	rest, query, _ := strings.Cut(rest, "?")
	rest = strings.TrimPrefix(rest, "//")
	if id == "ton" {
		rest = strings.TrimPrefix(rest, "transfer/")
	}
	if id == "eth" {
		var chainID string
		rest, chainID, _ = strings.Cut(strings.TrimPrefix(rest, "pay-"), "@")
		if c, err := strconv.ParseInt(chainID, 10, 64); chainID != "" && (err != nil || c != evm.ChainID) {
			return nil, errors.New("this code is for another network, not for " + a.Network)
		}
	}
	if rest == "" || strings.ContainsAny(rest, "/@:%&=") {
		return nil, errors.New("this code asks for more than a payment to an address, which this app does not support")
	}
	if id == "kas" {
		rest = "kaspa:" + rest // part of the address
	}
	r := &Scanned{To: rest}
	q, err := url.ParseQuery(query)
	if err != nil {
		return nil, errScan
	}
	for k, v := range q {
		if len(v) != 1 {
			return nil, errScan
		}
		switch strings.ToLower(k) {
		case "label", "message", "lightning", "reference": // for people, or for another way to pay
		case "amount":
			if inCoins[id] && !isToken {
				if _, err := chain.ParseUnits(v[0], 9); err != nil {
					return nil, errScan
				}
				r.Amount = v[0]
			}
		case "dt", "memo", "text", "note", "xnote":
			if a.Memo == "" || r.Memo != "" {
				return nil, errors.New("this code asks for a memo, which this app cannot send with " + a.Symbol)
			}
			r.Memo = v[0]
		case "spl-token":
			if !isToken || v[0] != token {
				return nil, errors.New("this code is for another token, not for " + a.Symbol + " on " + a.Network)
			}
		default:
			return nil, errors.New("this code asks for more than a payment to an address, which this app does not support")
		}
	}
	return r, nil
}
