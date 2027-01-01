package chain

import (
	"context"
	"errors"
	"fmt"
	"math/big"
)

// Spl is the tokens on Solana. The device works out both token accounts itself.
type Spl struct{ *Sol }

const splRent = 2_039_280 // lamports for opening a token account

var splPrograms = [2]string{"TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"}

func (s Spl) Tokens() []Token { return tokens2["solana"] }

type splHolding struct {
	amount  *big.Int
	program int
}

func (s Spl) holdings(ctx context.Context, owner string) (map[string]splHolding, error) {
	m := map[string]splHolding{}
	for i, p := range splPrograms {
		var r struct {
			Value []struct {
				Pubkey  string
				Account struct {
					Data struct {
						Parsed struct {
							Info struct {
								Mint   string
								State  string
								Amount struct{ Amount u64 } `json:"tokenAmount"`
							}
						}
					}
				}
			}
		}
		if err := s.call(ctx, &r, "getTokenAccountsByOwner", owner, map[string]string{"programId": p}, map[string]string{"encoding": "jsonParsed", "commitment": "confirmed"}); err != nil {
			return nil, err
		}
		for _, v := range r.Value {
			// Only the standard account can be spent from; others are rare leftovers.
			if a, err := tokenAccount(owner, p, v.Account.Data.Parsed.Info.Mint); err != nil || a != v.Pubkey || v.Account.Data.Parsed.Info.State == "frozen" {
				continue
			}
			m[v.Account.Data.Parsed.Info.Mint] = splHolding{v.Account.Data.Parsed.Info.Amount.Amount.big(), i}
		}
	}
	return m, nil
}
func (s Spl) TokenBalances(ctx context.Context, owner string) (map[string]*big.Int, error) {
	h, err := s.holdings(ctx, owner)
	if err != nil {
		return nil, err
	}
	m := map[string]*big.Int{}
	for k, v := range h {
		if v.amount.Sign() > 0 {
			m[k] = v.amount
		}
	}
	return m, nil
}

type splPlan struct {
	program int
	open    bool
}

func (s Spl) Prepare(ctx context.Context, from, to, _, amount string, tok *Token) (*Draft, error) {
	dst, err := Key32(to)
	if err != nil {
		return nil, err
	}
	if to == from {
		return nil, errOwn
	}
	if !onCurve(dst[:]) {
		return nil, errors.New("this is not a wallet address. Ask for the address of the wallet itself, not of a token account")
	}
	h, err := s.holdings(ctx, from)
	if err != nil {
		return nil, err
	}
	mine, ok := h[tok.Address]
	if !ok {
		return nil, fmt.Errorf("you have no %s", tok.Symbol)
	}
	n, err := spend(mine.amount, new(big.Int), new(big.Int), amount, tok.Decimals, tok.Symbol)
	if err != nil {
		return nil, err
	}
	acct, err := tokenAccount(to, splPrograms[mine.program], tok.Address)
	if err != nil {
		return nil, err
	}
	var them struct{ Value *struct{ Owner string } }
	if err := s.call(ctx, &them, "getAccountInfo", acct, map[string]string{"encoding": "base64", "commitment": "confirmed"}); err != nil {
		return nil, err
	}
	fee := uint64(solFee)
	if them.Value == nil {
		fee += splRent
	}
	sol, err := s.Balance(ctx, from)
	if err != nil {
		return nil, err
	}
	if sol.Cmp(ubig(fee)) < 0 {
		return nil, fmt.Errorf("sending this token costs %s SOL, and you have %s SOL", FormatUnits(ubig(fee), 9), FormatUnits(sol, 9))
	}
	return &Draft{From: from, To: to, Amount: n, Fee: ubig(fee), Token: tok, x: splPlan{mine.program, them.Value == nil}}, nil
}
func (s Spl) Request(ctx context.Context, d *Draft) ([]byte, error) {
	var r struct{ Value struct{ Blockhash string } }
	if err := s.call(ctx, &r, "getLatestBlockhash", map[string]string{"commitment": "confirmed"}); err != nil {
		return nil, err
	}
	bh, err := Key32(r.Value.Blockhash)
	if err != nil {
		return nil, errors.New("the network node sent an unreadable answer")
	}
	p := d.x.(splPlan)
	to, _ := Key32(d.To)
	mint, err := Key32(d.Token.Address)
	if err != nil {
		return nil, err
	}
	return (&facts{}).u8(p.program).u8(flag(p.open)).raw(to[:]).raw(mint[:]).u64(d.Amount.Uint64()).u8(d.Token.Decimals).raw(bh[:]).b, nil
}
func (s Spl) ID(_ *Draft, ans []byte) (string, error) {
	_, sig, pay, err := answer(ans, false)
	if err != nil {
		return "", err
	}
	return SolID(pay, sig)
}
func (s Spl) Send(ctx context.Context, d *Draft, ans []byte) (string, error) {
	_, sig, pay, err := answer(ans, false)
	if err != nil {
		return "", err
	}
	return s.Broadcast(ctx, pay, sig)
}
func (s Spl) Confirmed(ctx context.Context, h, _ string) (bool, bool, error) {
	return s.Sol.Confirmed(ctx, h)
}

// tokenAccount is where a wallet keeps one token: an address with no key, found by trying numbers.
func tokenAccount(owner, program, mint string) (string, error) {
	var b []byte
	for _, s := range []string{owner, program, mint} {
		k, err := Key32(s)
		if err != nil {
			return "", err
		}
		b = append(b, k[:]...)
	}
	ata, _ := Key32("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL")
	for n := 255; n >= 0; n-- {
		h := sha(append(append(append(b[:96:96], byte(n)), ata[:]...), "ProgramDerivedAddress"...))
		if !onCurve(h) {
			return Base58(h), nil
		}
	}
	return "", errors.New("no token account")
}

var (
	edP = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	edD = new(big.Int).Mod(new(big.Int).Mul(big.NewInt(-121665), new(big.Int).ModInverse(big.NewInt(121666), edP)), edP)
)

// onCurve tells whether 32 bytes are an Ed25519 point: (y²-1)/(dy²+1) must be a square.
func onCurve(k []byte) bool {
	b := make([]byte, 32)
	for i := range b {
		b[i] = k[31-i]
	}
	sign := b[0] >> 7
	b[0] &= 0x7f
	y := new(big.Int).SetBytes(b)
	y.Mod(y, edP)
	y2 := new(big.Int).Mul(y, y)
	u := new(big.Int).Sub(y2, big.NewInt(1))
	v := new(big.Int).Add(new(big.Int).Mul(edD, y2), big.NewInt(1))
	v.Mod(v, edP)
	x2 := u.Mul(u, v.ModInverse(v, edP))
	x2.Mod(x2, edP)
	return (x2.Sign() == 0 && sign == 0) || big.Jacobi(x2, edP) == 1
}
