package chain

import (
	"bytes"
	"context"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

/* ---- Cosmos Hub ---- */

type Atom struct{ web }

func NewAtom(url string) *Atom { return &Atom{web{URL: url, Name: "Cosmos"}} }

func (a *Atom) Balance(ctx context.Context, addr string) (*big.Int, error) {
	var r struct{ Balance struct{ Amount u64 } }
	err := a.get(ctx, "/cosmos/bank/v1beta1/balances/"+addr+"/by_denom?denom=uatom", &r)
	return r.Balance.Amount.big(), err
}

const atomGas = 200_000

func (a *Atom) Prepare(ctx context.Context, from, to, memo, amount string, _ *Token) (*Draft, error) {
	if b, ok := unbech32("cosmos", to); !ok || len(b) != 20 {
		return nil, badAddr("Cosmos")
	}
	if to == from {
		return nil, errOwn
	}
	if err := plainMemo(memo, 64); err != nil {
		return nil, err
	}
	bal, err := a.Balance(ctx, from)
	if err != nil {
		return nil, err
	}
	var p struct{ Price struct{ Amount string } }
	if err := a.get(ctx, "/feemarket/v1/gas_price/uatom", &p); err != nil {
		return nil, err
	}
	price, err := strconv.ParseFloat(p.Price.Amount, 64)
	if err != nil || price < 0 || price > 5 {
		return nil, a.unread()
	}
	fee := max(uint64(price*1.5*atomGas), 2000)
	n, err := spend(bal, new(big.Int), ubig(fee), amount, 6, "ATOM")
	if err != nil {
		return nil, err
	}
	return &Draft{From: from, To: to, Memo: memo, Amount: n, Fee: ubig(fee)}, nil
}
func (a *Atom) Request(ctx context.Context, d *Draft) ([]byte, error) {
	var r struct {
		Account struct {
			Number   u64 `json:"account_number"`
			Sequence u64
			Base     *struct {
				Number   u64 `json:"account_number"`
				Sequence u64
			} `json:"base_account"`
		}
	}
	if err := a.get(ctx, "/cosmos/auth/v1beta1/accounts/"+d.From, &r); err != nil {
		return nil, err
	}
	if r.Account.Base != nil {
		r.Account.Number, r.Account.Sequence = r.Account.Base.Number, r.Account.Base.Sequence
	}
	to, _ := unbech32("cosmos", d.To)
	return (&facts{}).raw(to).u64(d.Amount.Uint64()).u64(d.Fee.Uint64()).u64(atomGas).u64(uint64(r.Account.Number)).u64(uint64(r.Account.Sequence)).text(d.Memo).b, nil
}

// atomEnvelope keeps the body and signer parts of what was signed and adds the signature.
func atomEnvelope(ans []byte) ([]byte, error) {
	_, sig, pay, err := answer(ans, true)
	if err != nil {
		return nil, err
	}
	p := 0
	for i := byte(1); i <= 2; i++ {
		if p >= len(pay) || pay[p] != i<<3|2 {
			return nil, errors.New("the device returned an unusable payment")
		}
		l, n := binary.Uvarint(pay[p+1:])
		if n <= 0 || l > uint64(len(pay)) {
			return nil, errors.New("the device returned an unusable payment")
		}
		p += 1 + n + int(l)
	}
	if p > len(pay) {
		return nil, errors.New("the device returned an unusable payment")
	}
	return append(slices.Clone(pay[:p]), pb(3, sig[:64])...), nil
}
func (a *Atom) ID(_ *Draft, ans []byte) (string, error) {
	tx, err := atomEnvelope(ans)
	return strings.ToUpper(hex.EncodeToString(sha(tx))), err
}
func (a *Atom) Send(ctx context.Context, d *Draft, ans []byte) (string, error) {
	tx, err := atomEnvelope(ans)
	if err != nil {
		return "", err
	}
	var r struct {
		R struct {
			Hash string `json:"txhash"`
			Code int
			Log  string `json:"raw_log"`
		} `json:"tx_response"`
	}
	err = a.post(ctx, "/cosmos/tx/v1beta1/txs", map[string]string{"tx_bytes": base64.StdEncoding.EncodeToString(tx), "mode": "BROADCAST_MODE_SYNC"}, &r)
	if err == nil && r.R.Code != 0 && r.R.Code != 19 { // 19: it has this payment already
		err = fmt.Errorf("Cosmos refused this payment: %.160s", r.R.Log)
	}
	return sent(strings.ToUpper(hex.EncodeToString(sha(tx))), err)
}
func (a *Atom) Confirmed(ctx context.Context, h, _ string) (bool, bool, error) {
	var r struct {
		R struct {
			Height u64
			Code   int
		} `json:"tx_response"`
	}
	err := a.get(ctx, "/cosmos/tx/v1beta1/txs/"+h, &r)
	if missing(err) {
		return false, false, nil
	}
	return err == nil && r.R.Height > 0, r.R.Code == 0, err
}

/* ---- NEAR ---- */

type Near struct{ web }

func NewNear(url string) *Near { return &Near{web{URL: url, Name: "NEAR"}} }

type big128 struct{ v *big.Int }

func (b *big128) UnmarshalJSON(d []byte) error {
	n, ok := new(big.Int).SetString(strings.Trim(string(d), `"`), 10)
	if !ok || n.Sign() < 0 || n.BitLen() > 128 {
		return errors.New("not a number")
	}
	b.v = n
	return nil
}
func (b big128) big() *big.Int {
	if b.v == nil {
		return new(big.Int)
	}
	return b.v
}
func (n *Near) account(ctx context.Context, id string) (bal, held *big.Int, exists bool, err error) {
	var r struct {
		Amount  big128
		Storage int64 `json:"storage_usage"`
	}
	err = n.rpc(ctx, &r, "query", map[string]string{"request_type": "view_account", "finality": "final", "account_id": id})
	if err != nil && err.Error() == "UNKNOWN_ACCOUNT" {
		return new(big.Int), new(big.Int), false, nil
	}
	return r.Amount.big(), new(big.Int).Mul(big.NewInt(r.Storage), exp10(19)), err == nil, err
}
func exp10(n int64) *big.Int { return new(big.Int).Exp(big.NewInt(10), big.NewInt(n), nil) }
func (n *Near) Balance(ctx context.Context, id string) (*big.Int, error) {
	b, _, _, err := n.account(ctx, id)
	return b, err
}

var (
	nearName = regexp.MustCompile(`^(([a-z\d]+[-_])*[a-z\d]+\.)*([a-z\d]+[-_])*[a-z\d]+$`)
	hex64    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func (n *Near) Prepare(ctx context.Context, from, to, _, amount string, _ *Token) (*Draft, error) {
	if len(to) < 2 || len(to) > 64 || !nearName.MatchString(to) {
		return nil, badAddr("NEAR")
	}
	if to == from {
		return nil, errOwn
	}
	bal, held, _, err := n.account(ctx, from)
	if err != nil {
		return nil, err
	}
	if !hex64.MatchString(to) {
		if _, _, there, err := n.account(ctx, to); err != nil {
			return nil, err
		} else if !there {
			return nil, errors.New("there is no NEAR account with this name")
		}
	}
	fee := exp10(22) // 0.01 NEAR, more than a payment ever takes; the rest stays
	v, err := spend(bal, held, fee, amount, 24, "NEAR")
	if err != nil {
		return nil, err
	}
	return &Draft{From: from, To: to, Amount: v, Fee: fee, Ref: from}, nil
}
func (n *Near) Request(ctx context.Context, d *Draft) ([]byte, error) {
	key, _ := hex.DecodeString(d.From)
	var r struct {
		Nonce uint64
		Hash  string `json:"block_hash"`
		Error string
	}
	if err := n.rpc(ctx, &r, "query", map[string]string{"request_type": "view_access_key", "finality": "final", "account_id": d.From, "public_key": "ed25519:" + Base58(key)}); err != nil {
		return nil, err
	}
	bh, ok := unbase58(b58, r.Hash, 32)
	if !ok || r.Error != "" {
		return nil, n.unread()
	}
	return (&facts{}).u64(r.Nonce + 1).raw(bh).u128(d.Amount).text(d.To).b, nil
}
func nearEnvelope(ans []byte) (tx []byte, hash string, err error) {
	_, sig, pay, err := answer(ans, false)
	if err != nil {
		return nil, "", err
	}
	return bytes.Join([][]byte{pay, {0}, sig}, nil), Base58(sha(pay)), nil
}
func (n *Near) ID(_ *Draft, ans []byte) (string, error) {
	_, h, err := nearEnvelope(ans)
	return h, err
}
func (n *Near) Send(ctx context.Context, d *Draft, ans []byte) (string, error) {
	tx, h, err := nearEnvelope(ans)
	if err != nil {
		return "", err
	}
	var r json.RawMessage
	return sent(h, n.rpc(ctx, &r, "send_tx", map[string]string{"signed_tx_base64": base64.StdEncoding.EncodeToString(tx), "wait_until": "INCLUDED"}))
}
func (n *Near) Confirmed(ctx context.Context, h, ref string) (bool, bool, error) {
	var r struct {
		Final  string `json:"final_execution_status"`
		Status any
	}
	err := n.rpc(ctx, &r, "tx", map[string]string{"tx_hash": h, "sender_account_id": ref, "wait_until": "NONE"})
	if err != nil && err.Error() == "UNKNOWN_TRANSACTION" {
		return false, false, nil
	}
	s, _ := r.Status.(map[string]any)
	_, failed := s["Failure"]
	return err == nil && (r.Final == "FINAL" || r.Final == "EXECUTED"), !failed, err
}

/* ---- Aptos ---- */

type Apt struct {
	web
	Test bool
}

func NewApt(url string, test bool) *Apt { return &Apt{web{URL: url, Name: "Aptos"}, test} }

// id32 reads the 0x addresses of Aptos and Sui. Short forms are too easy to get wrong.
func id32(s, name string) ([]byte, error) {
	h, ok := strings.CutPrefix(strings.ToLower(s), "0x")
	b, err := hex.DecodeString(h)
	if !ok || err != nil || len(b) != 32 {
		return nil, badAddr(name)
	}
	return b, nil
}
func (a *Apt) Balance(ctx context.Context, addr string) (*big.Int, error) {
	var r u64
	err := a.get(ctx, "/accounts/"+addr+"/balance/0x1::aptos_coin::AptosCoin", &r)
	if missing(err) {
		return new(big.Int), nil
	}
	return r.big(), err
}

const aptGas = 3000

type aptPrice uint64

func (a *Apt) Prepare(ctx context.Context, from, to, _, amount string, _ *Token) (*Draft, error) {
	b, err := id32(to, "Aptos")
	if err != nil {
		return nil, err
	}
	to = "0x" + hex.EncodeToString(b)
	if to == from {
		return nil, errOwn
	}
	bal, err := a.Balance(ctx, from)
	if err != nil {
		return nil, err
	}
	var g struct {
		Price u64 `json:"gas_estimate"`
	}
	if err := a.get(ctx, "/estimate_gas_price", &g); err != nil {
		return nil, err
	}
	if g.Price == 0 || g.Price > 100_000 {
		return nil, a.unread()
	}
	fee := ubig(uint64(g.Price) * aptGas)
	n, err := spend(bal, new(big.Int), fee, amount, 8, "APT")
	if err != nil {
		return nil, err
	}
	return &Draft{From: from, To: to, Amount: n, Fee: fee, x: aptPrice(g.Price)}, nil
}
func (a *Apt) Request(ctx context.Context, d *Draft) ([]byte, error) {
	var r struct {
		Sequence u64 `json:"sequence_number"`
	}
	if err := a.get(ctx, "/accounts/"+d.From, &r); err != nil && !missing(err) {
		return nil, err
	}
	to, _ := id32(d.To, "Aptos")
	return (&facts{}).u8(1 + flag(a.Test)).raw(to).u64(d.Amount.Uint64()).u64(uint64(r.Sequence)).u64(aptGas).u64(uint64(d.x.(aptPrice))).u64(uint64(now().Unix()) + 300).b, nil
}
func aptEnvelope(ans []byte) ([]byte, error) {
	pub, sig, pay, err := answer(ans, false)
	if err != nil || len(pay) < 32 {
		return nil, errors.New("the device returned an unusable signature")
	}
	return bytes.Join([][]byte{pay[32:], {0, 32}, pub, {64}, sig}, nil), nil
}
func (a *Apt) ID(_ *Draft, ans []byte) (string, error) {
	tx, err := aptEnvelope(ans)
	tag := sha3.Sum256([]byte("APTOS::Transaction"))
	h := sha3.Sum256(append(append(tag[:], 0), tx...)) // 0: a payment by a person
	return "0x" + hex.EncodeToString(h[:]), err
}
func (a *Apt) Send(ctx context.Context, d *Draft, ans []byte) (string, error) {
	id, err := a.ID(d, ans)
	if err != nil {
		return "", err
	}
	tx, _ := aptEnvelope(ans)
	_, err = a.ask(ctx, "POST", "/transactions", "application/x.aptos.signed_transaction+bcs", tx)
	return sent(id, err)
}
func (a *Apt) Confirmed(ctx context.Context, h, _ string) (bool, bool, error) {
	var r struct {
		Type    string
		Success bool
	}
	err := a.get(ctx, "/transactions/by_hash/"+h, &r)
	if missing(err) {
		return false, false, nil
	}
	return err == nil && r.Type != "pending_transaction", r.Success, err
}

/* ---- Algorand ---- */

type Algo struct {
	web
	Test bool
}

func NewAlgo(url string, test bool) *Algo { return &Algo{web{URL: url, Name: "Algorand"}, test} }

func algoKey(s string) ([]byte, error) {
	b, ok := unbase32(s, 36)
	if ok {
		if h := sha512.Sum512_256(b[:32]); bytes.Equal(h[28:], b[32:]) {
			return b[:32], nil
		}
	}
	return nil, badAddr("Algorand")
}

type algoAccount struct {
	Amount u64
	Min    u64 `json:"min-balance"`
}

func (a *Algo) account(ctx context.Context, addr string) (r algoAccount, err error) {
	if err = a.get(ctx, "/v2/accounts/"+addr+"?exclude=all", &r); missing(err) {
		err = nil
	}
	return
}
func (a *Algo) Balance(ctx context.Context, addr string) (*big.Int, error) {
	r, err := a.account(ctx, addr)
	return r.Amount.big(), err
}
func (a *Algo) params(ctx context.Context) (fee, last uint64, err error) {
	var r struct {
		Min  u64 `json:"min-fee"`
		Last u64 `json:"last-round"`
	}
	err = a.get(ctx, "/v2/transactions/params", &r)
	if err == nil && (r.Last == 0 || r.Min > 1_000_000) {
		err = a.unread()
	}
	return max(uint64(r.Min), 1000), uint64(r.Last), err
}
func (a *Algo) Prepare(ctx context.Context, from, to, memo, amount string, _ *Token) (*Draft, error) {
	if _, err := algoKey(to); err != nil {
		return nil, err
	}
	if to == from {
		return nil, errOwn
	}
	if err := plainMemo(memo, 64); err != nil {
		return nil, err
	}
	me, err := a.account(ctx, from)
	if err != nil {
		return nil, err
	}
	them, err := a.account(ctx, to)
	if err != nil {
		return nil, err
	}
	fee, _, err := a.params(ctx)
	if err != nil {
		return nil, err
	}
	n, err := spend(me.Amount.big(), me.Min.big(), ubig(fee), amount, 6, "ALGO")
	if err != nil {
		return nil, err
	}
	if them.Amount == 0 && n.Cmp(ubig(100_000)) < 0 {
		return nil, errors.New("this address is new and needs at least 0.1 ALGO to open")
	}
	return &Draft{From: from, To: to, Memo: memo, Amount: n, Fee: ubig(fee)}, nil
}
func (a *Algo) Request(ctx context.Context, d *Draft) ([]byte, error) {
	_, last, err := a.params(ctx)
	if err != nil {
		return nil, err
	}
	to, _ := algoKey(d.To)
	return (&facts{}).u8(flag(a.Test)).raw(to).u64(d.Amount.Uint64()).u64(d.Fee.Uint64()).u64(last).u64(last + 200).text(d.Memo).b, nil
}
func algoEnvelope(ans []byte) (tx []byte, id string, err error) {
	_, sig, pay, err := answer(ans, false)
	if err != nil {
		return nil, "", err
	}
	h := sha512.Sum512_256(pay)
	return bytes.Join([][]byte{{0x82, 0xa3}, []byte("sig"), {0xc4, 64}, sig, {0xa3}, []byte("txn"), pay[2:]}, nil), b32.EncodeToString(h[:]), nil
}
func (a *Algo) ID(_ *Draft, ans []byte) (string, error) {
	_, id, err := algoEnvelope(ans)
	return id, err
}
func (a *Algo) Send(ctx context.Context, d *Draft, ans []byte) (string, error) {
	tx, id, err := algoEnvelope(ans)
	if err != nil {
		return "", err
	}
	_, err = a.ask(ctx, "POST", "/v2/transactions", "application/x-binary", tx)
	return sent(id, err)
}
func (a *Algo) Confirmed(ctx context.Context, h, _ string) (bool, bool, error) {
	var r struct {
		Round u64    `json:"confirmed-round"`
		Error string `json:"pool-error"`
	}
	err := a.get(ctx, "/v2/transactions/pending/"+h, &r)
	if missing(err) {
		return false, false, nil
	}
	return err == nil && (r.Round > 0 || r.Error != ""), r.Error == "", err
}

/* ---- Sui ---- */

type Sui struct{ web }

func NewSui(url string) *Sui { return &Sui{web{URL: url, Name: "Sui"}} }

const (
	suiCoins  = `query($a:SuiAddress!){address(address:$a){balance(coinType:"0x2::sui::SUI"){totalBalance} objects(first:50,filter:{type:"0x2::coin::Coin<0x2::sui::SUI>"}){nodes{address version digest contents{json}}}} epoch{referenceGasPrice}}`
	suiAmount = `query($a:SuiAddress!){address(address:$a){balance(coinType:"0x2::sui::SUI"){totalBalance}}}`
	suiSend   = `mutation($t:Base64!,$s:[Base64!]!){executeTransaction(transactionDataBcs:$t,signatures:$s){effects{digest status}}}`
	suiState  = `query($d:String!){transaction(digest:$d){effects{status}}}`
)

func (s *Sui) q(ctx context.Context, text string, vars map[string]any, out any) error {
	var r struct {
		Data   json.RawMessage
		Errors []struct{ Message string }
	}
	if err := s.post(ctx, "", map[string]any{"query": text, "variables": vars}, &r); err != nil {
		return err
	}
	if len(r.Errors) > 0 {
		return fmt.Errorf("Sui refused: %.200s", r.Errors[0].Message)
	}
	if json.Unmarshal(r.Data, out) != nil {
		return s.unread()
	}
	return nil
}
func (s *Sui) Balance(ctx context.Context, a string) (*big.Int, error) {
	var r struct {
		Address struct{ Balance struct{ TotalBalance u64 } }
	}
	err := s.q(ctx, suiAmount, map[string]any{"a": a}, &r)
	return r.Address.Balance.TotalBalance.big(), err
}

type suiPlan struct {
	price uint64
	coins [][]byte // id, version, digest: what the device reads
}

func (s *Sui) Prepare(ctx context.Context, from, to, _, amount string, _ *Token) (*Draft, error) {
	b, err := id32(to, "Sui")
	if err != nil {
		return nil, err
	}
	to = "0x" + hex.EncodeToString(b)
	if to == from {
		return nil, errOwn
	}
	var r struct {
		Address struct {
			Objects struct {
				Nodes []struct {
					Address, Digest string
					Version         u64
					Contents        struct{ Json struct{ Balance u64 } }
				}
			}
		}
		Epoch struct{ ReferenceGasPrice u64 }
	}
	if err := s.q(ctx, suiCoins, map[string]any{"a": from}, &r); err != nil {
		return nil, err
	}
	price := uint64(r.Epoch.ReferenceGasPrice)
	if price == 0 || price > 100_000 {
		return nil, s.unread()
	}
	c := r.Address.Objects.Nodes
	sort.Slice(c, func(i, j int) bool { return c[i].Contents.Json.Balance > c[j].Contents.Json.Balance })
	c = c[:min(len(c), 12)] // what the device takes in one payment
	bal := new(big.Int)
	for _, x := range c {
		bal.Add(bal, x.Contents.Json.Balance.big())
	}
	fee := ubig(4_500_000 + 2000*price) // two objects' storage and the work, unused fee comes back
	n, err := spend(bal, new(big.Int), fee, amount, 9, "SUI")
	if err != nil {
		return nil, err
	}
	p := suiPlan{price: price}
	sum, need := new(big.Int), new(big.Int).Add(n, fee)
	for _, x := range c {
		if sum.Cmp(need) >= 0 {
			break
		}
		id, err := id32(x.Address, "Sui")
		dg, ok := unbase58(b58, x.Digest, 32)
		if err != nil || !ok {
			return nil, s.unread()
		}
		p.coins = append(p.coins, (&facts{}).raw(id).u64(uint64(x.Version)).raw(dg).b)
		sum.Add(sum, x.Contents.Json.Balance.big())
	}
	return &Draft{From: from, To: to, Amount: n, Fee: fee, x: p}, nil
}
func (s *Sui) Request(_ context.Context, d *Draft) ([]byte, error) {
	p := d.x.(suiPlan)
	to, _ := id32(d.To, "Sui")
	return (&facts{}).raw(to).u64(d.Amount.Uint64()).u64(p.price).u64(d.Fee.Uint64()).u8(len(p.coins)).raw(bytes.Join(p.coins, nil)).b, nil
}
func suiEnvelope(ans []byte) (tx, sig, digest string, err error) {
	pub, sg, pay, err := answer(ans, false)
	if err != nil || len(pay) < 4 {
		return "", "", "", errors.New("the device returned an unusable signature")
	}
	return base64.StdEncoding.EncodeToString(pay[3:]), base64.StdEncoding.EncodeToString(bytes.Join([][]byte{{0}, sg, pub}, nil)), Base58(blake2b(32, []byte("TransactionData::"), pay[3:])), nil
}
func (s *Sui) ID(_ *Draft, ans []byte) (string, error) {
	_, _, id, err := suiEnvelope(ans)
	return id, err
}
func (s *Sui) Send(ctx context.Context, d *Draft, ans []byte) (string, error) {
	tx, sig, dg, err := suiEnvelope(ans)
	if err != nil {
		return "", err
	}
	var r struct {
		ExecuteTransaction struct {
			Effects struct{ Digest, Status string }
		}
	}
	return sent(dg, s.q(ctx, suiSend, map[string]any{"t": tx, "s": []string{sig}}, &r))
}
func (s *Sui) Confirmed(ctx context.Context, h, _ string) (bool, bool, error) {
	var r struct {
		Transaction *struct{ Effects struct{ Status string } }
	}
	err := s.q(ctx, suiState, map[string]any{"d": h}, &r)
	if err != nil || r.Transaction == nil {
		return false, false, err
	}
	st := r.Transaction.Effects.Status
	return st != "", st == "SUCCESS", nil
}

/* ---- Filecoin ---- */

type Fil struct{ web }

func NewFil(url string) *Fil { return &Fil{web{URL: url, Name: "Filecoin"}} }

// filAddr reads f1, f2, f3, f410 and 0x addresses.
func filAddr(s string) (raw []byte, text string, err error) {
	if strings.HasPrefix(s, "0x") {
		_, a, err := EthAddress(s)
		if err != nil {
			return nil, "", err
		}
		raw = append([]byte{4, 10}, a[:]...)
		return raw, filText(raw), nil
	}
	size := map[string]int{"f1": 20, "f2": 20, "f3": 48}
	head, n := "", 0
	if strings.HasPrefix(s, "f410f") {
		head, n, raw = "f410f", 20, []byte{4, 10}
	} else if len(s) > 2 && size[s[:2]] > 0 {
		head, n, raw = s[:2], size[s[:2]], []byte{s[1] - '0'}
	}
	b, ok := unbase32(strings.ToUpper(strings.TrimPrefix(s, head)), n+4)
	if head == "" || !ok || strings.ToLower(s) != s {
		return nil, "", badAddr("Filecoin")
	}
	raw = append(raw, b[:n]...)
	if !bytes.Equal(blake2b(4, raw), b[n:]) {
		return nil, "", badAddr("Filecoin")
	}
	return raw, s, nil
}
func filText(raw []byte) string {
	head, b := "f"+string('0'+rune(raw[0])), raw[1:]
	if raw[0] == 4 {
		head, b = "f410f", raw[2:]
	}
	return head + strings.ToLower(b32.EncodeToString(append(slices.Clone(b), blake2b(4, raw)...)))
}
func (f *Fil) Balance(ctx context.Context, a string) (*big.Int, error) {
	var r big128
	err := f.rpc(ctx, &r, "Filecoin.WalletBalance", []any{a})
	return r.big(), err
}

type filMessage struct {
	Version    int
	To, From   string
	Nonce      uint64
	Value      string
	GasLimit   int64
	GasFeeCap  string
	GasPremium string
	Method     int
	Params     string
}
type filGas struct{ limit, cap, tip uint64 }

func (f *Fil) Prepare(ctx context.Context, from, to, _, amount string, _ *Token) (*Draft, error) {
	_, to, err := filAddr(to)
	if err != nil {
		return nil, err
	}
	if to == from {
		return nil, errOwn
	}
	bal, err := f.Balance(ctx, from)
	if err != nil {
		return nil, err
	}
	var g struct {
		GasLimit              int64
		GasFeeCap, GasPremium u64
	}
	m := filMessage{To: to, From: from, Value: "1", GasFeeCap: "0", GasPremium: "0"}
	if err := f.rpc(ctx, &g, "Filecoin.GasEstimateMessageGas", []any{m, map[string]string{"MaxFee": "0"}, nil}); err != nil {
		return nil, err
	}
	if g.GasLimit <= 0 || g.GasLimit > 1e10 || g.GasFeeCap == 0 || uint64(g.GasFeeCap) > 1e12 {
		return nil, f.unread()
	}
	gas := filGas{uint64(g.GasLimit) * 5 / 4, uint64(g.GasFeeCap) * 5 / 4, 0}
	gas.tip = min(uint64(g.GasPremium), gas.cap)
	fee := new(big.Int).Mul(ubig(gas.limit), ubig(gas.cap))
	n, err := spend(bal, new(big.Int), fee, amount, 18, "FIL")
	if err != nil {
		return nil, err
	}
	return &Draft{From: from, To: to, Amount: n, Fee: fee, x: &filPlan{filGas: gas}}, nil
}

type filPlan struct {
	filGas
	nonce uint64
}

func (f *Fil) Request(ctx context.Context, d *Draft) ([]byte, error) {
	p := d.x.(*filPlan)
	if err := f.rpc(ctx, &p.nonce, "Filecoin.MpoolGetNonce", []any{d.From}); err != nil {
		return nil, err
	}
	raw, _, err := filAddr(d.To)
	if err != nil {
		return nil, err
	}
	return (&facts{}).u8(len(raw)).raw(raw).u64(p.nonce).u128(d.Amount).u64(p.limit).u64(p.cap).u64(p.tip).b, nil
}
func filEnvelope(d *Draft, ans []byte) (map[string]any, string, error) {
	_, sig, pay, err := answer(ans, true)
	if err != nil {
		return nil, "", err
	}
	p := d.x.(*filPlan)
	m := filMessage{To: d.To, From: d.From, Nonce: p.nonce, Value: d.Amount.String(), GasLimit: int64(p.limit), GasFeeCap: strconv.FormatUint(p.cap, 10), GasPremium: strconv.FormatUint(p.tip, 10)}
	// The network names a payment by its signed form.
	b := append([]byte{0x82}, pay...)
	b = append(append(b, 0x58, 66, 1), sig...)
	cid := append([]byte{1, 0x71, 0xa0, 0xe4, 2, 32}, blake2b(32, b)...)
	return map[string]any{"Message": m, "Signature": map[string]any{"Type": 1, "Data": sig}}, "b" + strings.ToLower(b32.EncodeToString(cid)), nil
}

type filCid struct {
	Cid string `json:"/"`
}

func (f *Fil) ID(d *Draft, ans []byte) (string, error) {
	_, id, err := filEnvelope(d, ans)
	return id, err
}
func (f *Fil) Send(ctx context.Context, d *Draft, ans []byte) (string, error) {
	m, id, err := filEnvelope(d, ans)
	if err != nil {
		return "", err
	}
	var r filCid
	return sent(id, f.rpc(ctx, &r, "Filecoin.MpoolPush", []any{m}))
}
func (f *Fil) Confirmed(ctx context.Context, h, _ string) (bool, bool, error) {
	var r *struct{ Receipt struct{ ExitCode int } }
	err := f.rpc(ctx, &r, "Filecoin.StateSearchMsg", []any{nil, filCid{h}, -1, true})
	if err != nil || r == nil {
		return false, false, err
	}
	return true, r.Receipt.ExitCode == 0, nil
}
