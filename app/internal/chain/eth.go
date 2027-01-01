package chain

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

type Token struct {
	Symbol, Address, Name string
	Decimals              int
}

type Eth struct {
	rpc
	ChainID int64
	Tokens  []Token
	Coin    string // what fees are paid in
	L1Fee   bool   // Base also charges for the space used on Ethereum
}

func NewEth(url string, chainID int64, tokens ...Token) *Eth {
	e := &Eth{ChainID: chainID, Tokens: tokens, Coin: "ETH"}
	e.URL = url
	return e
}

// EthAddress checks length and, for mixed case, the checksum. It returns the
// address in checksum form.
func EthAddress(s string) (string, [20]byte, error) {
	var a [20]byte
	s = strings.TrimSpace(s)
	h, ok := strings.CutPrefix(s, "0x")
	b, err := hex.DecodeString(h)
	if !ok || err != nil || len(b) != 20 {
		return "", a, errors.New("this is not a valid Ethereum address")
	}
	copy(a[:], b)
	low := hex.EncodeToString(b)
	sum := Keccak256([]byte(low))
	c := []byte(low)
	for i := range c {
		if c[i] >= 'a' && sum[i/2]>>(4*(1-i%2))&15 >= 8 {
			c[i] -= 32
		}
	}
	if h != low && h != strings.ToUpper(low) && h != string(c) {
		return "", a, errors.New("this address has a typo: its checksum does not match")
	}
	return "0x" + string(c), a, nil
}

func (e *Eth) num(ctx context.Context, method string, p ...any) (*big.Int, error) {
	var s string
	if err := e.call(ctx, &s, method, p...); err != nil {
		return nil, err
	}
	if s == "0x" {
		return new(big.Int), nil
	}
	return hexNum(s)
}

// hexNum reads what fits the network's own numbers: nothing negative, nothing above 256 bits.
func hexNum(s string) (*big.Int, error) {
	n, ok := new(big.Int).SetString(strings.TrimPrefix(s, "0x"), 16)
	if !ok || n.Sign() < 0 || n.BitLen() > 256 {
		return nil, errUnread
	}
	return n, nil
}

func (e *Eth) Balance(ctx context.Context, addr string) (*big.Int, error) {
	return e.num(ctx, "eth_getBalance", addr, "latest")
}

func (e *Eth) TokenBalance(ctx context.Context, t Token, addr string) (*big.Int, error) {
	data := "0x70a08231" + strings.Repeat("0", 24) + strings.ToLower(addr[2:])
	return e.num(ctx, "eth_call", map[string]string{"to": t.Address, "data": data}, "latest")
}

// dataFee asks the network's own oracle, and doubles the answer because it moves.
func (e *Eth) dataFee(ctx context.Context, t *EthTx) (*big.Int, error) {
	raw := t.Unsigned()
	d := append(selector("getL1Fee(bytes)"), word(32)...)
	d = append(append(d, word(int64(len(raw)))...), raw...)
	d = append(d, make([]byte, (32-len(raw)%32)%32)...)
	n, err := e.num(ctx, "eth_call", map[string]string{"to": "0x420000000000000000000000000000000000000F", "data": "0x" + hex.EncodeToString(d)}, "latest")
	if err != nil {
		return nil, err
	}
	return n.Lsh(n, 1), nil
}

func selector(sig string) []byte { h := Keccak256([]byte(sig)); return h[:4:4] }
func word(n int64) []byte        { return big.NewInt(n).FillBytes(make([]byte, 32)) }

const (
	multicall = "0xcA11bde05977b3631167028862bE2a173976CA11" // Multicall3, the same on every network used here
	batch     = 150
)

// TokenBalances returns every balance above zero, by token address.
func (e *Eth) TokenBalances(ctx context.Context, addr string) (map[string]*big.Int, error) {
	_, who, err := EthAddress(addr)
	if err != nil {
		return nil, err
	}
	out := map[string]*big.Int{}
	for from := 0; from < len(e.Tokens); from += batch {
		list := e.Tokens[from:min(from+batch, len(e.Tokens))]
		// aggregate3((address target, bool allowFailure, bytes callData)[])
		d := append(append(selector("aggregate3((address,bool,bytes)[])"), word(32)...), word(int64(len(list)))...)
		for i := range list {
			d = append(d, word(int64(32*len(list)+192*i))...)
		}
		for _, t := range list {
			_, a, err := EthAddress(t.Address)
			if err != nil {
				return nil, err
			}
			d = append(append(d, make([]byte, 12)...), a[:]...)
			d = append(append(append(d, word(1)...), word(96)...), word(36)...)
			d = append(append(d, 0x70, 0xa0, 0x82, 0x31), make([]byte, 12)...)
			d = append(append(d, who[:]...), make([]byte, 28)...)
		}
		var s string
		if err := e.call(ctx, &s, "eth_call", map[string]string{"to": multicall, "data": "0x" + hex.EncodeToString(d)}, "latest"); err != nil {
			return nil, err
		}
		r, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
		bad := errors.New("the network node sent an unreadable answer")
		at := func(p int) (int, bool) {
			if p < 0 || p+32 > len(r) {
				return 0, false
			}
			n := new(big.Int).SetBytes(r[p : p+32])
			return int(n.Int64()), n.BitLen() < 31
		}
		n, ok := at(32)
		if err != nil || !ok || n != len(list) {
			return nil, bad
		}
		for i, t := range list {
			p, ok1 := at(64 + 32*i)
			p += 64
			good, ok2 := at(p)
			size, ok3 := at(p + 64)
			if !ok1 || !ok2 || !ok3 {
				return nil, bad
			}
			if good == 1 && size >= 32 && p+128 <= len(r) {
				if v := new(big.Int).SetBytes(r[p+96 : p+128]); v.Sign() > 0 {
					out[t.Address] = v
				}
			}
		}
	}
	return out, nil
}

type EthTx struct {
	Chain, Nonce, Tip, FeeCap, Gas, Value *big.Int
	To                                    [20]byte
	Data                                  []byte
}

func rlp(prefix byte, b []byte) []byte {
	if prefix == 0x80 && len(b) == 1 && b[0] < 0x80 {
		return b
	}
	if len(b) < 56 {
		return append([]byte{prefix + byte(len(b))}, b...)
	}
	l := big.NewInt(int64(len(b))).Bytes()
	return append(append([]byte{prefix + 55 + byte(len(l))}, l...), b...)
}

func (t *EthTx) encode(sig []byte) []byte {
	var b []byte
	for _, n := range []*big.Int{t.Chain, t.Nonce, t.Tip, t.FeeCap, t.Gas} {
		b = append(b, rlp(0x80, n.Bytes())...)
	}
	b = append(b, rlp(0x80, t.To[:])...)
	b = append(b, rlp(0x80, t.Value.Bytes())...)
	b = append(b, rlp(0x80, t.Data)...)
	b = append(b, 0xC0)
	if sig != nil {
		for _, v := range [][]byte{sig[64:], sig[:32], sig[32:64]} {
			b = append(b, rlp(0x80, new(big.Int).SetBytes(v).Bytes())...)
		}
	}
	return append([]byte{2}, rlp(0xC0, b)...)
}

// Unsigned is what the device reads, shows and hashes.
func (t *EthTx) Unsigned() []byte { return t.encode(nil) }

func (t *EthTx) MaxFee() *big.Int { return new(big.Int).Mul(t.Gas, t.FeeCap) }

// highFee is, in thousandths of a coin, where the device starts to warn (g_nets in
// core/coins/cv_coin_registry.c).
var highFee = map[int64]int64{1: 100, 56: 50, 137: 5000, 42161: 10, 43114: 500, 8453: 10, 11155111: 100, 10: 10, 59144: 10, 100: 5000, 146: 5000, 25: 10000, 999: 100}

func (e *Eth) high() *big.Int {
	m := highFee[e.ChainID]
	if m == 0 {
		m = 100
	}
	return new(big.Int).Mul(big.NewInt(m), big.NewInt(1e15))
}

// Dear tells that the fee is far above what is usual, or costs more than is sent.
func (e *Eth) Dear(t *EthTx, token bool) bool {
	f := t.MaxFee()
	return f.Cmp(e.high()) > 0 || !token && f.Cmp(t.Value) > 0
}

// Prepare prices a transfer. amount "max" sends everything left after the fee.
func (e *Eth) Prepare(ctx context.Context, from, to, amount string, tok *Token) (*EthTx, *big.Int, error) {
	fail := func(err error) (*EthTx, *big.Int, error) { return nil, nil, err }
	_, dst, err := EthAddress(to)
	if err != nil {
		return fail(err)
	}
	id, err := e.num(ctx, "eth_chainId")
	if err != nil {
		return fail(err)
	}
	if id.Int64() != e.ChainID {
		return fail(fmt.Errorf("the network node is on the wrong chain (%s, expected %d)", id, e.ChainID))
	}
	bal, err := e.Balance(ctx, from)
	if err != nil {
		return fail(err)
	}
	nonce, err := e.num(ctx, "eth_getTransactionCount", from, "pending")
	if err != nil {
		return fail(err)
	}
	var head struct{ BaseFeePerGas string }
	if err := e.call(ctx, &head, "eth_getBlockByNumber", "latest", false); err != nil {
		return fail(err)
	}
	base, err := hexNum(head.BaseFeePerGas)
	if err != nil {
		return fail(errors.New("the network node did not report a fee"))
	}
	tip, err := e.num(ctx, "eth_maxPriorityFeePerGas")
	if err != nil {
		return fail(err)
	}
	t := &EthTx{Chain: big.NewInt(e.ChainID), Nonce: nonce, Tip: tip, To: dst, Value: new(big.Int),
		FeeCap: new(big.Int).Add(new(big.Int).Lsh(base, 1), tip)}

	sent := new(big.Int)
	have, dec := bal, 18
	if tok != nil {
		if have, err = e.TokenBalance(ctx, *tok, from); err != nil {
			return fail(err)
		}
		dec = tok.Decimals
	}
	max := amount == "max"
	if max {
		sent.Set(have)
	} else if sent, err = ParseUnits(amount, dec); err != nil {
		return fail(err)
	}
	if sent.Cmp(have) > 0 {
		return fail(fmt.Errorf("you have %s, which is less than this amount", FormatUnits(have, dec)))
	}
	if sent.Sign() == 0 {
		return fail(errors.New("there is nothing to send yet"))
	}
	call := map[string]string{"from": from, "to": to}
	if tok != nil {
		t.Data = append([]byte{0xa9, 0x05, 0x9c, 0xbb}, make([]byte, 64)...)
		copy(t.Data[16:], dst[:])
		sent.FillBytes(t.Data[36:])
		if _, t.To, err = EthAddress(tok.Address); err != nil {
			return fail(err)
		}
		call["to"], call["data"] = tok.Address, "0x"+hex.EncodeToString(t.Data)
	} else {
		v := sent
		if max {
			v = new(big.Int) // the real value depends on the gas we are about to learn
		}
		call["value"] = "0x" + v.Text(16)
	}
	if t.Gas, err = e.num(ctx, "eth_estimateGas", call); err != nil {
		return fail(fmt.Errorf("the network would reject this: %w", err))
	}
	if t.Gas.Int64() != 21000 {
		t.Gas.Div(t.Gas.Mul(t.Gas, big.NewInt(12)), big.NewInt(10))
	}
	need := t.MaxFee()
	if need.Cmp(new(big.Int).Mul(e.high(), big.NewInt(10))) > 0 { // no honest server asks for this
		return fail(fmt.Errorf("the network node asks for an absurd fee, %s %s. Try again later", FormatUnits(need, 18), e.Coin))
	}
	if e.L1Fee {
		extra, err := e.dataFee(ctx, t)
		if err != nil {
			return fail(err)
		}
		need.Add(need, extra)
	}
	if tok == nil {
		if max {
			sent.Sub(sent, need)
		}
		t.Value = sent
		need = new(big.Int).Add(need, sent)
	}
	if sent.Sign() <= 0 || need.Cmp(bal) > 0 {
		return fail(fmt.Errorf("not enough %s for the network fee (up to %s %s)", e.Coin, FormatUnits(t.MaxFee(), 18), e.Coin))
	}
	return t, sent, nil
}

// ID is the payment's number, known before it is sent.
func (t *EthTx) ID(sig []byte) (string, error) {
	if len(sig) != 65 || sig[64] > 1 {
		return "", errSig
	}
	h := Keccak256(t.encode(sig))
	return "0x" + hex.EncodeToString(h[:]), nil
}

func (e *Eth) Broadcast(ctx context.Context, t *EthTx, sig []byte) (string, error) {
	id, err := t.ID(sig)
	if err != nil {
		return "", err
	}
	var h string
	return sent(id, e.call(ctx, &h, "eth_sendRawTransaction", "0x"+hex.EncodeToString(t.encode(sig))))
}

// Confirmed reports done=false while the transaction is still pending.
func (e *Eth) Confirmed(ctx context.Context, hash string) (done, ok bool, err error) {
	var r *struct{ Status string }
	if err = e.call(ctx, &r, "eth_getTransactionReceipt", hash); err != nil || r == nil {
		return false, false, err
	}
	return true, r.Status == "0x1", nil
}
