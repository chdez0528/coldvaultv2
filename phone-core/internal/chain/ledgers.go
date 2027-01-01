package chain

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strconv"
	"strings"
	"time"
)

/* ---- XRP Ledger ---- */

type Xrp struct{ web }

func NewXrp(url string) *Xrp { return &Xrp{web{URL: url, Name: "XRP Ledger"}} }

func (x *Xrp) cmd(ctx context.Context, method string, p map[string]any, out any) (string, error) {
	var r struct{ Result json.RawMessage }
	if err := x.post(ctx, "", map[string]any{"method": method, "params": []any{p}}, &r); err != nil {
		return "", err
	}
	var e struct {
		Error   string
		Message string `json:"error_message"`
	}
	if json.Unmarshal(r.Result, &e) != nil || json.Unmarshal(r.Result, out) != nil {
		return "", x.unread()
	}
	return e.Error, nil
}

type xrpAccount struct {
	Data struct {
		Balance  u64
		Sequence uint32
		Owners   uint64 `json:"OwnerCount"`
		Flags    uint32
	} `json:"account_data"`
}

func (x *Xrp) account(ctx context.Context, a string) (r xrpAccount, exists bool, err error) {
	e, err := x.cmd(ctx, "account_info", map[string]any{"account": a, "ledger_index": "current"}, &r)
	if err == nil && e != "" && e != "actNotFound" {
		err = errors.New("the XRP Ledger server refused: " + e)
	}
	return r, e == "", err
}
func (x *Xrp) Balance(ctx context.Context, a string) (*big.Int, error) {
	r, _, err := x.account(ctx, a)
	return r.Data.Balance.big(), err
}
func (x *Xrp) Prepare(ctx context.Context, from, to, memo, amount string, _ *Token) (*Draft, error) {
	if strings.HasPrefix(to, "X") {
		return nil, errors.New("use the address that starts with r, and type its tag separately")
	}
	b, ok := unbase58check(xrp58, to, 21)
	if !ok || b[0] != 0 {
		return nil, badAddr("XRP")
	}
	if to == from {
		return nil, errOwn
	}
	if _, err := strconv.ParseUint(memo, 10, 32); memo != "" && err != nil {
		return nil, errors.New("a destination tag is a whole number up to 4294967295")
	}
	me, _, err := x.account(ctx, from)
	if err != nil {
		return nil, err
	}
	them, there, err := x.account(ctx, to)
	if err != nil {
		return nil, err
	}
	if memo == "" && them.Data.Flags&0x00020000 != 0 {
		return nil, errors.New("this address only accepts payments with a destination tag")
	}
	var f struct {
		Drops struct {
			Open u64 `json:"open_ledger_fee"`
		}
	}
	if _, err := x.cmd(ctx, "fee", map[string]any{}, &f); err != nil {
		return nil, err
	}
	fee := max(uint64(f.Drops.Open)*6/5, 12)
	if fee > 2_000_000 {
		return nil, errors.New("the XRP Ledger is very busy and fees are absurd. Try again later")
	}
	var info struct {
		Info struct {
			Ledger struct {
				Base float64 `json:"reserve_base_xrp"`
				Inc  float64 `json:"reserve_inc_xrp"`
			} `json:"validated_ledger"`
		}
	}
	if _, err := x.cmd(ctx, "server_info", map[string]any{}, &info); err != nil {
		return nil, err
	}
	base, inc := info.Info.Ledger.Base, info.Info.Ledger.Inc
	keep := ubig(uint64((base + inc*float64(me.Data.Owners)) * 1e6))
	n, err := spend(me.Data.Balance.big(), keep, ubig(fee), amount, 6, "XRP")
	if err != nil {
		return nil, err
	}
	if !there && n.Cmp(ubig(uint64(base*1e6))) < 0 {
		return nil, fmt.Errorf("this address is new and needs at least %g XRP to open", base)
	}
	return &Draft{From: from, To: to, Memo: memo, Amount: n, Fee: ubig(fee)}, nil
}
func (x *Xrp) Request(ctx context.Context, d *Draft) ([]byte, error) {
	me, _, err := x.account(ctx, d.From)
	if err != nil {
		return nil, err
	}
	var l struct {
		Index uint32 `json:"ledger_current_index"`
	}
	if _, err := x.cmd(ctx, "ledger_current", map[string]any{}, &l); err != nil {
		return nil, err
	}
	if l.Index == 0 {
		return nil, x.unread()
	}
	to, _ := unbase58check(xrp58, d.To, 21)
	f, tag := &facts{}, uint64(0)
	if d.Memo != "" {
		tag, _ = strconv.ParseUint(d.Memo, 10, 32)
		f.u8(1)
	} else {
		f.u8(0)
	}
	return f.raw(to[1:]).u32(uint32(tag)).u64(d.Amount.Uint64()).u64(d.Fee.Uint64()).u32(me.Data.Sequence).u32(l.Index + 75).b, nil // about five minutes
}

// xrpBlob puts the signature in its place, right before the two addresses.
func xrpBlob(ans []byte) ([]byte, error) {
	_, sig, pay, err := answer(ans, true)
	if err != nil || len(pay) < 90 {
		return nil, errors.New("the device returned an unusable signature")
	}
	s := append(der(sig[:32]), der(sig[32:64])...)
	s = append([]byte{0x30, byte(len(s))}, s...)
	at := len(pay) - 44
	return bytes.Join([][]byte{pay[4:at], {0x74, byte(len(s))}, s, pay[at:]}, nil), nil
}
func (x *Xrp) ID(_ *Draft, ans []byte) (string, error) {
	blob, err := xrpBlob(ans)
	h := sha512.Sum512(append([]byte("TXN\x00"), blob...))
	return strings.ToUpper(hex.EncodeToString(h[:32])), err
}
func (x *Xrp) Send(ctx context.Context, d *Draft, ans []byte) (string, error) {
	id, err := x.ID(d, ans)
	if err != nil {
		return "", err
	}
	blob, _ := xrpBlob(ans)
	var r struct {
		Result  string `json:"engine_result"`
		Message string `json:"engine_result_message"`
	}
	e, err := x.cmd(ctx, "submit", map[string]any{"tx_blob": strings.ToUpper(hex.EncodeToString(blob))}, &r)
	switch {
	case err != nil:
	case e == "" && r.Result == "":
		err = x.unread()
	case e == "" && strings.HasPrefix(r.Result, "tec"): // not final: another ledger may still accept it
		err = &Unclear{fmt.Errorf("the XRP Ledger hesitates: %s", r.Message)}
	case e != "" || !(strings.HasPrefix(r.Result, "tes") || strings.HasPrefix(r.Result, "ter") || r.Result == "tefALREADY"):
		err = vague(e, fmt.Errorf("the XRP Ledger refused this payment: %s%s", e, r.Message))
	}
	return sent(id, err)
}
func (x *Xrp) Confirmed(ctx context.Context, h, _ string) (bool, bool, error) {
	var r struct {
		Validated bool
		Meta      struct{ TransactionResult string }
	}
	e, err := x.cmd(ctx, "tx", map[string]any{"transaction": h}, &r)
	return err == nil && e == "" && r.Validated, r.Meta.TransactionResult == "tesSUCCESS", err
}

/* ---- Stellar ---- */

type Xlm struct {
	web
	Test bool
}

func NewXlm(url string, test bool) *Xlm { return &Xlm{web{URL: url, Name: "Stellar"}, test} }

func xlmKey(s string) ([]byte, error) {
	b, ok := unbase32(s, 35)
	if !ok || b[0] != 6<<3 || binary.LittleEndian.Uint16(b[33:]) != crc16(b[:33]) {
		if strings.HasPrefix(s, "M") {
			return nil, errors.New("use the address that starts with G, and type the memo separately")
		}
		return nil, badAddr("Stellar")
	}
	return b[1:33], nil
}

type xlmAccount struct {
	Sequence u64
	Entries  uint64 `json:"subentry_count"`
	Sponsors int64  `json:"num_sponsoring"`
	Paid     int64  `json:"num_sponsored"`
	Balances []struct {
		Kind    string `json:"asset_type"`
		Balance string
		Selling string `json:"selling_liabilities"`
	}
	Data map[string]string
}

func (x *Xlm) account(ctx context.Context, a string) (r xlmAccount, bal *big.Int, exists bool, err error) {
	bal = new(big.Int)
	if err = x.get(ctx, "/accounts/"+a, &r); missing(err) {
		return r, bal, false, nil
	}
	for _, b := range r.Balances {
		if b.Kind == "native" {
			if bal, err = units(b.Balance, 7); err != nil {
				return r, new(big.Int), false, x.unread()
			}
		}
	}
	return r, bal, err == nil, err
}

// units is ParseUnits that also takes zero, for what servers say.
func units(s string, dec int) (*big.Int, error) {
	if strings.Trim(s, "0.") == "" {
		return new(big.Int), nil
	}
	return ParseUnits(s, dec)
}
func (x *Xlm) Balance(ctx context.Context, a string) (*big.Int, error) {
	_, b, _, err := x.account(ctx, a)
	return b, err
}
func (x *Xlm) Prepare(ctx context.Context, from, to, memo, amount string, _ *Token) (*Draft, error) {
	if _, err := xlmKey(to); err != nil {
		return nil, err
	}
	if to == from {
		return nil, errOwn
	}
	if err := plainMemo(memo, 28); err != nil {
		return nil, err
	}
	me, bal, _, err := x.account(ctx, from)
	if err != nil {
		return nil, err
	}
	them, _, there, err := x.account(ctx, to)
	if err != nil {
		return nil, err
	}
	if memo == "" && them.Data["config.memo_required"] != "" {
		return nil, errors.New("this address only accepts payments with a memo")
	}
	var st struct {
		Charged struct{ P95 u64 } `json:"fee_charged"`
	}
	if err := x.get(ctx, "/fee_stats", &st); err != nil {
		return nil, err
	}
	fee := min(max(uint64(st.Charged.P95), 100), 1_000_000)
	held := int64(2) + int64(me.Entries) + me.Sponsors - me.Paid
	keep := big.NewInt(max(held, 0) * 5_000_000)
	for _, b := range me.Balances {
		if v, e := units(b.Selling, 7); b.Kind == "native" && e == nil {
			keep.Add(keep, v)
		}
	}
	n, err := spend(bal, keep, ubig(fee), amount, 7, "XLM")
	if err != nil {
		return nil, err
	}
	if !there && n.Cmp(ubig(10_000_000)) < 0 {
		return nil, errors.New("this address is new and needs at least 1 XLM to open")
	}
	return &Draft{From: from, To: to, Memo: memo, Amount: n, Fee: ubig(fee), x: !there}, nil
}
func (x *Xlm) Request(ctx context.Context, d *Draft) ([]byte, error) {
	me, _, _, err := x.account(ctx, d.From)
	if err != nil {
		return nil, err
	}
	to, _ := xlmKey(d.To)
	f := (&facts{}).u8(flag(x.Test)).u8(flag(d.x == true)).raw(to).u64(d.Amount.Uint64()).u32(uint32(d.Fee.Uint64())).u64(uint64(me.Sequence) + 1).u64(uint64(now().Unix()) + 300)
	if d.Memo == "" {
		return f.u8(0).b, nil
	}
	if n, err := strconv.ParseUint(d.Memo, 10, 64); err == nil && strconv.FormatUint(n, 10) == d.Memo {
		return f.u8(2).u64(n).b, nil // exchanges hand out numbers as "ID" memos
	}
	return f.u8(1).text(d.Memo).b, nil
}
func flag(b bool) int {
	if b {
		return 1
	}
	return 0
}
func xlmEnvelope(ans []byte) ([]byte, error) {
	pub, sig, pay, err := answer(ans, false)
	if err != nil {
		return nil, err
	}
	return bytes.Join([][]byte{pay, {0, 0, 0, 1}, pub[28:], {0, 0, 0, 64}, sig}, nil), nil
}
func (x *Xlm) ID(_ *Draft, ans []byte) (string, error) {
	_, _, pay, err := answer(ans, false)
	net := "Public Global Stellar Network ; September 2015"
	if x.Test {
		net = "Test SDF Network ; September 2015"
	}
	return hex.EncodeToString(sha(append(sha([]byte(net)), pay...))), err
}
func (x *Xlm) Send(ctx context.Context, d *Draft, ans []byte) (string, error) {
	id, err := x.ID(d, ans)
	if err != nil {
		return "", err
	}
	env, _ := xlmEnvelope(ans)
	_, err = x.ask(ctx, "POST", "/transactions", "application/x-www-form-urlencoded", []byte("tx="+url.QueryEscape(base64.StdEncoding.EncodeToString(env))))
	var no *refusal
	if errors.As(err, &no) && no.Status == 400 {
		var e struct {
			Extras struct {
				Codes json.RawMessage `json:"result_codes"`
			}
		}
		json.Unmarshal([]byte(no.Body), &e)
		err = fmt.Errorf("Stellar refused this payment: %.160s", e.Extras.Codes)
	}
	return sent(id, err)
}
func (x *Xlm) Confirmed(ctx context.Context, h, _ string) (bool, bool, error) {
	var r struct{ Successful bool }
	err := x.get(ctx, "/transactions/"+h, &r)
	if missing(err) {
		return false, false, nil
	}
	return err == nil, r.Successful, err
}

/* ---- Tron ---- */

type Trx struct{ web }

func NewTrx(url string) *Trx { return &Trx{web{URL: url, Name: "Tron", Gap: 400 * time.Millisecond}} }

func (t *Trx) Tokens() []Token { return tokens2["tron"] }

func trxID(s string) ([]byte, error) {
	b, ok := unbase58check(b58, s, 21)
	if !ok || b[0] != 0x41 {
		return nil, badAddr("Tron")
	}
	return b[1:], nil
}

type trxAccount struct {
	Data []struct {
		Balance u64
		Trc20   []map[string]string
	}
}

func (t *Trx) account(ctx context.Context, a string) (r trxAccount, err error) {
	err = t.get(ctx, "/v1/accounts/"+a, &r)
	return
}
func (t *Trx) Balance(ctx context.Context, a string) (*big.Int, error) {
	r, err := t.account(ctx, a)
	if err != nil || len(r.Data) == 0 {
		return new(big.Int), err
	}
	return r.Data[0].Balance.big(), nil
}
func (t *Trx) TokenBalances(ctx context.Context, a string) (map[string]*big.Int, error) {
	r, err := t.account(ctx, a)
	if err != nil {
		return nil, err
	}
	m := map[string]*big.Int{}
	for _, d := range r.Data {
		for _, e := range d.Trc20 {
			for k, v := range e {
				if n, ok := new(big.Int).SetString(v, 10); ok && n.Sign() > 0 {
					m[k] = n
				}
			}
		}
	}
	return m, nil
}
func (t *Trx) Prepare(ctx context.Context, from, to, _, amount string, tok *Token) (*Draft, error) {
	id, err := trxID(to)
	if err != nil {
		return nil, err
	}
	if to == from {
		return nil, errOwn
	}
	me, err := t.account(ctx, from)
	if err != nil {
		return nil, err
	}
	bal := new(big.Int)
	if len(me.Data) > 0 {
		bal = me.Data[0].Balance.big()
	}
	if tok == nil {
		them, err := t.account(ctx, to)
		if err != nil {
			return nil, err
		}
		fee := uint64(400_000) // a payment's space, if today's free share is used up
		if len(them.Data) == 0 {
			fee = 1_500_000 // opening an account
		}
		n, err := spend(bal, new(big.Int), ubig(fee), amount, 6, "TRX")
		if err != nil {
			return nil, err
		}
		return &Draft{From: from, To: to, Amount: n, Fee: ubig(fee)}, nil
	}
	held, err := t.TokenBalances(ctx, from)
	if err != nil {
		return nil, err
	}
	have := held[tok.Address]
	if have == nil {
		have = new(big.Int)
	}
	n, err := spend(have, new(big.Int), new(big.Int), amount, tok.Decimals, tok.Symbol)
	if err != nil {
		return nil, err
	}
	// Try it without sending, to learn what the token's contract will charge.
	var r struct {
		Result struct {
			Result  bool
			Message string
		}
		Energy uint64                               `json:"energy_used"`
		Tx     struct{ Ret []struct{ Ret string } } `json:"transaction"`
	}
	arg := hex.EncodeToString(make([]byte, 12)) + hex.EncodeToString(id) + hex.EncodeToString(n.FillBytes(make([]byte, 32)))
	if err := t.post(ctx, "/wallet/triggerconstantcontract", map[string]any{"owner_address": from, "contract_address": tok.Address, "function_selector": "transfer(address,uint256)", "parameter": arg, "visible": true}, &r); err != nil {
		return nil, err
	}
	if !r.Result.Result || r.Energy == 0 || (len(r.Tx.Ret) > 0 && r.Tx.Ret[0].Ret == "FAILED") {
		return nil, errors.New("the token's contract would refuse this payment")
	}
	var p struct {
		P []struct {
			Key   string
			Value int64
		} `json:"chainParameter"`
	}
	if err := t.get(ctx, "/wallet/getchainparameters", &p); err != nil {
		return nil, err
	}
	price := uint64(0)
	for _, k := range p.P {
		if k.Key == "getEnergyFee" && k.Value > 0 {
			price = uint64(k.Value)
		}
	}
	if price == 0 || price > 100_000 || r.Energy > 10_000_000 {
		return nil, t.unread()
	}
	limit := r.Energy * price * 6 / 5
	fee := ubig(limit + 400_000)
	if bal.Cmp(fee) < 0 {
		var res struct {
			Limit u64 `json:"EnergyLimit"`
			Used  u64 `json:"EnergyUsed"`
		}
		if err := t.post(ctx, "/wallet/getaccountresource", map[string]any{"address": from, "visible": true}, &res); err != nil {
			return nil, err
		}
		if uint64(res.Limit) < uint64(res.Used)+r.Energy {
			return nil, fmt.Errorf("sending this token costs up to %s TRX, and you have %s TRX", FormatUnits(fee, 6), FormatUnits(bal, 6))
		}
	}
	return &Draft{From: from, To: to, Amount: n, Fee: fee, Token: tok, x: limit}, nil
}
func (t *Trx) Request(ctx context.Context, d *Draft) ([]byte, error) {
	var b struct {
		ID     string `json:"blockID"`
		Header struct {
			Raw struct{ Timestamp uint64 } `json:"raw_data"`
		} `json:"block_header"`
	}
	if err := t.post(ctx, "/wallet/getnowblock", map[string]any{}, &b); err != nil {
		return nil, err
	}
	id, err := hex.DecodeString(b.ID)
	if err != nil || len(id) != 32 || b.Header.Raw.Timestamp == 0 {
		return nil, t.unread()
	}
	to, _ := trxID(d.To)
	at := b.Header.Raw.Timestamp
	f := (&facts{}).raw(id[6:8]).raw(id[8:16]).u64(at + 300_000).u64(at)
	if d.Token == nil {
		return f.u64(0).u8(0).raw(to).u64(d.Amount.Uint64()).b, nil
	}
	c, err := trxID(d.Token.Address)
	if err != nil {
		return nil, err
	}
	return f.u64(d.x.(uint64)).u8(1).raw(to).raw(c).raw(d.Amount.FillBytes(make([]byte, 32))).b, nil
}
func trxEnvelope(ans []byte) (tx []byte, id string, err error) {
	_, sig, pay, err := answer(ans, true)
	if err != nil {
		return nil, "", err
	}
	s := append(append([]byte{}, sig[:64]...), sig[64]+27)
	return append(pb(1, pay), pb(2, s)...), hex.EncodeToString(sha(pay)), nil
}
func (t *Trx) ID(_ *Draft, ans []byte) (string, error) {
	_, id, err := trxEnvelope(ans)
	return id, err
}
func (t *Trx) Send(ctx context.Context, d *Draft, ans []byte) (string, error) {
	tx, id, err := trxEnvelope(ans)
	if err != nil {
		return "", err
	}
	var r struct {
		Result        bool
		Code, Message string
	}
	err = t.post(ctx, "/wallet/broadcasthex", map[string]string{"transaction": hex.EncodeToString(tx)}, &r)
	if err == nil && !r.Result && r.Code == "" {
		err = t.unread()
	}
	if err == nil && !r.Result && r.Code != "DUP_TRANSACTION_ERROR" {
		if m, e := hex.DecodeString(r.Message); e == nil {
			r.Message = string(m)
		}
		err = vague(r.Code+r.Message, fmt.Errorf("Tron refused this payment: %s %.160s", r.Code, r.Message))
	}
	return sent(id, err)
}
func (t *Trx) Confirmed(ctx context.Context, h, _ string) (bool, bool, error) {
	var r struct {
		Block   uint64 `json:"blockNumber"`
		Result  string
		Receipt struct{ Result string }
	}
	err := t.post(ctx, "/wallet/gettransactioninfobyid", map[string]string{"value": h}, &r)
	return r.Block > 0, r.Result != "FAILED" && (r.Receipt.Result == "" || r.Receipt.Result == "SUCCESS"), err
}
