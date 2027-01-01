package chain

import (
	"bytes"
	"context"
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
	"time"
)

/* ---- Tezos ---- */

// Xtz asks a node for everything and TzKT whether a payment went through.
type Xtz struct {
	web
	Index *web
}

func NewXtz(node, index string) *Xtz {
	return &Xtz{web{URL: node, Name: "Tezos"}, &web{URL: index, Name: "Tezos"}}
}

var xtzKinds = []struct {
	head string
	tag  []byte
}{{"\x06\xa1\x9f", []byte{0, 0}}, {"\x06\xa1\xa1", []byte{0, 1}}, {"\x06\xa1\xa4", []byte{0, 2}}, {"\x06\xa1\xa6", []byte{0, 3}}, {"\x02\x5a\x79", []byte{1}}}

func xtzAddr(s string) ([]byte, error) {
	if b, ok := unbase58check(b58, s, 23); ok {
		for _, k := range xtzKinds {
			if string(b[:3]) == k.head {
				return append(append(slices.Clone(k.tag), b[3:]...), 0)[:22], nil
			}
		}
	}
	return nil, badAddr("Tezos")
}

const xtzHead = "/chains/main/blocks/head/context/contracts/"

func (x *Xtz) Balance(ctx context.Context, a string) (*big.Int, error) {
	var r u64
	err := x.get(ctx, xtzHead+a+"/balance", &r)
	if missing(err) {
		err = nil
	}
	return r.big(), err
}

type xtzPlan struct {
	reveal                 bool
	fee, gas, storage, own uint64
}

func (x *Xtz) Prepare(ctx context.Context, from, to, _, amount string, _ *Token) (*Draft, error) {
	raw, err := xtzAddr(to)
	if err != nil {
		return nil, err
	}
	if to == from {
		return nil, errOwn
	}
	bal, err := x.Balance(ctx, from)
	if err != nil {
		return nil, err
	}
	var key *string
	if err := x.get(ctx, xtzHead+from+"/manager_key", &key); err != nil && !missing(err) {
		return nil, err
	}
	p := xtzPlan{reveal: key == nil, fee: 1000, gas: 3000}
	fee := p.fee
	if p.reveal {
		p.own = 600
		fee += p.own
	}
	if raw[0] == 1 {
		fee += 1000
		p.fee, p.gas = 2000, 10000
	} else if them, err := x.Balance(ctx, to); err != nil {
		return nil, err
	} else if them.Sign() == 0 {
		p.storage = 257
		fee += 257 * 250 // what the network burns to open an account
	}
	n, err := spend(bal, ubig(1), ubig(fee), amount, 6, "XTZ")
	if err != nil {
		return nil, err
	}
	return &Draft{From: from, To: to, Amount: n, Fee: ubig(fee), x: p}, nil
}
func (x *Xtz) Request(ctx context.Context, d *Draft) ([]byte, error) {
	var count u64
	if err := x.get(ctx, xtzHead+d.From+"/counter", &count); err != nil {
		return nil, err
	}
	var block string
	if err := x.get(ctx, "/chains/main/blocks/head~2/hash", &block); err != nil {
		return nil, err
	}
	b, ok := unbase58check(b58, block, 34)
	if !ok || b[0] != 1 || b[1] != 0x34 {
		return nil, x.unread()
	}
	p, f := d.x.(xtzPlan), &facts{}
	to, _ := xtzAddr(d.To)
	gas := uint64(0)
	if p.reveal {
		gas = 1500
	}
	f.raw(b[2:]).u8(flag(p.reveal)).u64(p.own).u64(gas).u64(uint64(count) + 1)
	return f.u64(p.fee).u64(p.gas).u64(p.storage).u64(d.Amount.Uint64()).raw(to).b, nil
}
func xtzEnvelope(ans []byte) (op, id string, err error) {
	_, sig, pay, err := answer(ans, false)
	if err != nil {
		return "", "", err
	}
	b := append(slices.Clone(pay[1:]), sig...)
	return hex.EncodeToString(b), base58check(append([]byte{5, 0x74}, blake2b(32, b)...)), nil
}
func (x *Xtz) ID(_ *Draft, ans []byte) (string, error) {
	_, id, err := xtzEnvelope(ans)
	return id, err
}
func (x *Xtz) Send(ctx context.Context, d *Draft, ans []byte) (string, error) {
	op, id, err := xtzEnvelope(ans)
	if err != nil {
		return "", err
	}
	var r string
	return sent(id, x.post(ctx, "/injection/operation", op, &r))
}
func (x *Xtz) Confirmed(ctx context.Context, h, _ string) (bool, bool, error) {
	var ok *bool
	b, err := x.Index.ask(ctx, "GET", "/v1/operations/"+h+"/status", "", nil)
	if err != nil || len(b) == 0 {
		return false, false, err
	}
	if json.Unmarshal(b, &ok) != nil {
		return false, false, x.unread()
	}
	return ok != nil, ok != nil && *ok, nil
}

/* ---- Hedera ---- */

// Hbar reads from a mirror node and hands payments to one consensus node.
type Hbar struct {
	web
	Node *web
}

const hbarNode = 3 // 0.0.3, the account behind the node below

func NewHbar(mirror, node string) *Hbar {
	return &Hbar{web{URL: mirror, Name: "Hedera"}, &web{URL: node, Name: "Hedera"}}
}

var hbarID = regexp.MustCompile(`^0\.0\.([1-9]\d{0,17})$`)

type hbarAccount struct {
	Account string
	Balance struct{ Balance u64 }
	Signed  bool `json:"receiver_sig_required"`
	Deleted bool
}

func (h *Hbar) account(ctx context.Context, a string) (r hbarAccount, id uint64, err error) {
	if err = h.get(ctx, "/api/v1/accounts/"+a+"?transactions=false", &r); missing(err) {
		return r, 0, nil
	}
	if err != nil {
		return
	}
	m := hbarID.FindStringSubmatch(r.Account)
	if m == nil {
		return r, 0, h.unread()
	}
	id, _ = strconv.ParseUint(m[1], 10, 64)
	return
}
func (h *Hbar) Balance(ctx context.Context, a string) (*big.Int, error) {
	r, _, err := h.account(ctx, a)
	return r.Balance.Balance.big(), err
}

type hbarPlan struct{ me, to uint64 }

func (h *Hbar) Prepare(ctx context.Context, from, to, memo, amount string, _ *Token) (*Draft, error) {
	if strings.HasPrefix(to, "0x") {
		if _, _, err := EthAddress(to); err != nil {
			return nil, err
		}
	} else if !hbarID.MatchString(to) {
		return nil, errors.New("this is not a valid Hedera account. It looks like 0.0.1234567")
	}
	if err := plainMemo(memo, 64); err != nil {
		return nil, err
	}
	me, my, err := h.account(ctx, from)
	if err != nil {
		return nil, err
	}
	them, id, err := h.account(ctx, to)
	if err != nil {
		return nil, err
	}
	switch {
	case my == 0:
		return nil, errors.New("your Hedera account opens with the first HBAR you receive")
	case id == my:
		return nil, errOwn
	case id == 0 || them.Deleted:
		return nil, errors.New("there is no Hedera account at this address")
	case them.Signed:
		return nil, errors.New("this account only accepts payments that its owner also signs")
	}
	fee := ubig(20_000_000) // the most it may cost; the network takes far less
	n, err := spend(me.Balance.Balance.big(), new(big.Int), fee, amount, 8, "HBAR")
	if err != nil {
		return nil, err
	}
	return &Draft{From: from, To: them.Account, Memo: memo, Amount: n, Fee: fee, x: hbarPlan{my, id}}, nil
}
func (h *Hbar) Request(ctx context.Context, d *Draft) ([]byte, error) {
	var r struct {
		Blocks []struct{ Timestamp struct{ To string } }
	}
	if err := h.get(ctx, "/api/v1/blocks?limit=1&order=desc", &r); err != nil {
		return nil, err
	}
	if len(r.Blocks) == 0 {
		return nil, h.unread()
	}
	s, ns, _ := strings.Cut(r.Blocks[0].Timestamp.To, ".")
	sec, err := strconv.ParseUint(s, 10, 40)
	nano, err2 := strconv.ParseUint(ns, 10, 30)
	if err != nil || err2 != nil {
		return nil, h.unread()
	}
	p := d.x.(hbarPlan)
	d.Ref = fmt.Sprintf("0.0.%d-%d-%09d", p.me, sec, nano)
	return (&facts{}).u64(p.me).u64(p.to).u64(d.Amount.Uint64()).u64(hbarNode).u64(sec).u32(uint32(nano)).u64(d.Fee.Uint64()).text(d.Memo).b, nil
}
func hbarEnvelope(ans []byte) ([]byte, error) {
	pub, sig, pay, err := answer(ans, true)
	if err != nil {
		return nil, err
	}
	pair := pb(1, append(pb(1, pub), pb(6, sig[:64])...))
	return pb(5, append(pb(1, pay), pb(2, pair)...)), nil
}
func (h *Hbar) ID(d *Draft, ans []byte) (string, error) {
	_, err := hbarEnvelope(ans)
	return d.Ref, err
}
func (h *Hbar) Send(ctx context.Context, d *Draft, ans []byte) (string, error) {
	tx, err := hbarEnvelope(ans)
	if err != nil {
		return "", err
	}
	b, err := h.Node.ask(ctx, "POST", "/proto.CryptoService/cryptoTransfer", "application/grpc-web+proto", append(binary.BigEndian.AppendUint32([]byte{0}, uint32(len(tx))), tx...))
	if err != nil {
		return d.Ref, err
	}
	if len(b) < 5 || b[0] != 0 || uint64(binary.BigEndian.Uint32(b[1:])) > uint64(len(b)-5) {
		return d.Ref, &Unclear{errors.New("the Hedera node gave no answer")}
	}
	if m := b[5 : 5+binary.BigEndian.Uint32(b[1:])]; len(m) > 1 && m[0] == 8 {
		if code, _ := binary.Uvarint(m[1:]); code != 0 && code != 11 { // 11: it has this payment already
			return "", fmt.Errorf("Hedera refused this payment (code %d)", code)
		}
	}
	return d.Ref, nil
}
func (h *Hbar) Confirmed(ctx context.Context, id, _ string) (bool, bool, error) {
	var r struct{ Transactions []struct{ Result string } }
	err := h.get(ctx, "/api/v1/transactions/"+id, &r)
	if missing(err) || (err == nil && len(r.Transactions) == 0) {
		return false, false, nil
	}
	return err == nil, err == nil && r.Transactions[0].Result == "SUCCESS", err
}

/* ---- Polkadot (Asset Hub, where DOT lives since late 2025) ---- */

type Dot struct{ web }

func NewDot(url string) *Dot { return &Dot{web{URL: url, Name: "Polkadot"}} }

const dotAlive, dotFee = 100_000_000, 200_000_000 // 0.01 and 0.02 DOT

func dotKey(s string) ([]byte, error) {
	b, ok := unbase58(b58, s, 35)
	if !ok || b[0] != 0 || !bytes.Equal(blake2b(64, []byte("SS58PRE"), b[:33])[:2], b[33:]) {
		return nil, errors.New("this is not a valid Polkadot address. It starts with 1")
	}
	return b[1:33], nil
}

type dotAccount struct {
	nonce        uint32
	free, locked *big.Int
}

func (p *Dot) head(ctx context.Context) (hash string, number uint64, err error) {
	if err = p.rpc(ctx, &hash, "chain_getFinalizedHead", []any{}); err != nil {
		return
	}
	var h struct{ Number string }
	if err = p.rpc(ctx, &h, "chain_getHeader", []any{hash}); err != nil {
		return
	}
	number, err = strconv.ParseUint(strings.TrimPrefix(h.Number, "0x"), 16, 32)
	if err != nil {
		err = p.unread()
	}
	return
}
func (p *Dot) account(ctx context.Context, a string, at ...string) (r dotAccount, err error) {
	k, err := dotKey(a)
	if err != nil {
		return
	}
	q := []any{"0x26aa394eea5630e07c48ae0c9558cef7b99d880ec681799c0cf30e8886371da9" + hex.EncodeToString(blake2b(16, k)) + hex.EncodeToString(k)}
	for _, h := range at {
		q = append(q, h)
	}
	r.free, r.locked = new(big.Int), new(big.Int)
	var s *string
	if err = p.rpc(ctx, &s, "state_getStorage", q); err != nil || s == nil {
		return
	}
	b, e := hex.DecodeString(strings.TrimPrefix(*s, "0x"))
	if e != nil || len(b) < 64 {
		return r, p.unread()
	}
	num := func(i int) *big.Int {
		x := slices.Clone(b[i : i+16])
		slices.Reverse(x)
		return new(big.Int).SetBytes(x)
	}
	r.nonce, r.free = binary.LittleEndian.Uint32(b), num(16)
	if r.locked = r.locked.Sub(num(48), num(32)); r.locked.Sign() < 0 { // held money counts towards locks
		r.locked.SetInt64(0)
	}
	return
}
func (p *Dot) Balance(ctx context.Context, a string) (*big.Int, error) {
	r, err := p.account(ctx, a)
	return r.free, err
}
func (p *Dot) Prepare(ctx context.Context, from, to, _, amount string, _ *Token) (*Draft, error) {
	if _, err := dotKey(to); err != nil {
		return nil, err
	}
	if to == from {
		return nil, errOwn
	}
	me, err := p.account(ctx, from)
	if err != nil {
		return nil, err
	}
	them, err := p.account(ctx, to)
	if err != nil {
		return nil, err
	}
	keep := ubig(dotAlive)
	if me.locked.Cmp(keep) > 0 {
		keep = me.locked
	}
	n, err := spend(me.free, keep, ubig(dotFee), amount, 10, "DOT")
	if err != nil {
		return nil, err
	}
	if them.free.Sign() == 0 && n.Cmp(ubig(dotAlive)) < 0 {
		return nil, errors.New("this address is new and needs at least 0.01 DOT to open")
	}
	return &Draft{From: from, To: to, Amount: n, Fee: ubig(dotFee)}, nil
}
func (p *Dot) Request(ctx context.Context, d *Draft) ([]byte, error) {
	hash, n, err := p.head(ctx)
	if err != nil {
		return nil, err
	}
	bh, err := hex.DecodeString(strings.TrimPrefix(hash, "0x"))
	if err != nil || len(bh) != 32 {
		return nil, p.unread()
	}
	var v struct {
		SpecName                        string
		SpecVersion, TransactionVersion uint32
	}
	if err := p.rpc(ctx, &v, "state_getRuntimeVersion", []any{}); err != nil {
		return nil, err
	}
	var nonce uint32
	if err := p.rpc(ctx, &nonce, "system_accountNextIndex", []any{d.From}); err != nil {
		return nil, err
	}
	d.Ref = fmt.Sprintf("%s %d %d", d.From, nonce, n)
	to, _ := dotKey(d.To)
	return (&facts{}).raw(to).u64(d.Amount.Uint64()).u16(7 | uint16(n%256)<<4).u32(nonce).u32(v.SpecVersion).u32(v.TransactionVersion).raw(bh).b, nil
}
func dotEnvelope(ans []byte) ([]byte, error) {
	pub, sig, pay, err := answer(ans, false)
	if err != nil {
		return nil, err
	}
	call := 36
	if len(pay) > 35 {
		switch pay[35] & 3 {
		case 1:
			call++
		case 2:
			call += 3
		case 3:
			call += int(pay[35]>>2) + 4
		}
	}
	extra := len(pay) - 73
	if extra <= call {
		return nil, errors.New("the device returned an unusable payment")
	}
	b := slices.Concat([]byte{0x84, 0}, pub, []byte{0}, sig, pay[call:extra], pay[:call])
	return append(binary.LittleEndian.AppendUint16(nil, uint16(len(b)<<2|1)), b...), nil
}
func (p *Dot) ID(_ *Draft, ans []byte) (string, error) {
	tx, err := dotEnvelope(ans)
	return "0x" + hex.EncodeToString(blake2b(32, tx)), err
}
func (p *Dot) Send(ctx context.Context, d *Draft, ans []byte) (string, error) {
	tx, err := dotEnvelope(ans)
	if err != nil {
		return "", err
	}
	var r string
	return sent("0x"+hex.EncodeToString(blake2b(32, tx)), p.rpc(ctx, &r, "author_submitExtrinsic", []any{"0x" + hex.EncodeToString(tx)}))
}

// Confirmed goes by the account's payment count: nodes do not look up hashes.
func (p *Dot) Confirmed(ctx context.Context, _, ref string) (bool, bool, error) {
	var from string
	var nonce uint32
	var block uint64
	if n, _ := fmt.Sscan(ref, &from, &nonce, &block); n != 3 {
		return false, false, nil
	}
	hash, n, err := p.head(ctx)
	if err != nil {
		return false, false, err
	}
	a, err := p.account(ctx, from, hash)
	if err != nil {
		return false, false, err
	}
	return a.nonce > nonce || n > block+300, a.nonce > nonce, nil
}

/* ---- Toncoin ---- */

type Ton struct{ web }

func NewTon(url string) *Ton { return &Ton{web{URL: url, Name: "TON", Gap: 1100 * time.Millisecond}} }

// Wallet v4R2's published code.
const tonCode = "te6ccgECFAEAAtQAART/APSkE/S88sgLAQIBIAIPAgFIAwYC5tAB0NMDIXGwkl8E4CLXScEgkl8E4ALTHyGCEHBsdWe9IoIQZHN0cr2wkl8F4AP6QDAg+kQByMoHy//J0O1E0IEBQNch9AQwXIEBCPQKb6Exs5JfB+AF0z/IJYIQcGx1Z7qSODDjDQOCEGRzdHK6kl8G4w0EBQB4AfoA9AQw+CdvIjBQCqEhvvLgUIIQcGx1Z4MesXCAGFAEywUmzxZY+gIZ9ADLaRfLH1Jgyz8gyYBA+wAGAIpQBIEBCPRZMO1E0IEBQNcgyAHPFvQAye1UAXKwjiOCEGRzdHKDHrFwgBhQBcsFUAPPFiP6AhPLassfyz/JgED7AJJfA+ICASAHDgIBIAgNAgFYCQoAPbKd+1E0IEBQNch9AQwAsjKB8v/ydABgQEI9ApvoTGACASALDAAZrc52omhAIGuQ64X/wAAZrx32omhAEGuQ64WPwAARuMl+1E0NcLH4AFm9JCtvaiaECAoGuQ+gIYRw1AgIR6STfSmRDOaQPp/5g3gSgBt4EBSJhxWfMYQE+PKDCNcYINMf0x/THwL4I7vyZO1E0NMf0x/T//QE0VFDuvKhUVG68qIF+QFUEGT5EPKj+AAkpMjLH1JAyx9SMMv/UhD0AMntVPgPAdMHIcAAn2xRkyDXSpbTB9QC+wDoMOAhwAHjACHAAuMAAcADkTDjDQOkyMsfEssfy/8QERITAG7SB/oA1NQi+QAFyMoHFcv/ydB3dIAYyMsFywIizxZQBfoCFMtrEszMyXP7AMhAFIEBCPRR8qcCAHCBAQjXGPoA0z/IVCBHgQEI9FHyp4IQbm90ZXB0gBjIywXLAlAGzxZQBPoCFMtqEssfyz/Jc/sAAgBsgQEI1xj6ANM/MFIkgQEI9Fnyp4IQZHN0cnB0gBjIywXLAlAFzxZQA/oCE8tqyx8Syz/Jc/sAAAr0AMntVA=="

// cell holds up to 1023 bits, written here as text, and up to four more cells.
type cell struct {
	bits string
	refs []*cell
}

func bitText(b []byte) string {
	s := ""
	for _, v := range b {
		s += fmt.Sprintf("%08b", v)
	}
	return s
}
func (c *cell) body() []byte { // two size bytes, then the bits, closed with a 1 if they end inside a byte
	n := len(c.bits)
	b, s := []byte{byte(len(c.refs)), byte(n/8 + (n+7)/8)}, c.bits
	if n%8 > 0 {
		s += "1"
	}
	for ; len(s) > 0; s = s[min(8, len(s)):] {
		v, _ := strconv.ParseUint((s + "0000000")[:8], 2, 8)
		b = append(b, byte(v))
	}
	return b
}
func (c *cell) hash() (h []byte, depth int) {
	b, tail := c.body(), []byte{}
	for _, r := range c.refs {
		x, d := r.hash()
		depth = max(depth, d+1)
		b, tail = append(b, byte(d>>8), byte(d)), append(tail, x...)
	}
	return sha(append(b, tail...)), depth
}

// boc writes a tree of cells the way nodes read it: every cell before the ones it points to.
func (c *cell) boc() []byte {
	var list []*cell
	at := map[*cell]int{}
	var walk func(*cell)
	walk = func(x *cell) {
		if _, ok := at[x]; ok {
			return
		}
		at[x] = -1
		for i := len(x.refs) - 1; i >= 0; i-- {
			walk(x.refs[i])
		}
		list = append(list, x)
	}
	walk(c)
	slices.Reverse(list)
	for i, x := range list {
		at[x] = i
	}
	var d []byte
	for _, x := range list {
		d = append(d, x.body()...)
		for _, r := range x.refs {
			d = append(d, byte(at[r]))
		}
	}
	h := []byte{0xb5, 0xee, 0x9c, 0x72, 1, 2, byte(len(list)), 1, 0}
	return append(append(binary.BigEndian.AppendUint16(h, uint16(len(d))), 0), d...)
}

// unboc reads the wallet code above, which has the same simple form.
func unboc(b []byte) *cell {
	list := make([]*cell, b[6])
	for i := range list {
		list[i] = &cell{}
	}
	size := int(b[5])
	p := 6 + 3 + size + 1
	for _, c := range list {
		r, n := int(b[p]&7), int(b[p+1])
		c.bits = bitText(b[p+2 : p+2+(n+1)/2])
		if n%2 == 1 {
			c.bits = c.bits[:strings.LastIndexByte(c.bits, '1')]
		}
		p += 2 + (n+1)/2
		for ; r > 0; r-- {
			c.refs = append(c.refs, list[b[p]])
			p++
		}
	}
	return list[0]
}

type tonAddr struct {
	wc     byte
	id     []byte
	bounce bool
}

func tonParse(s string) (tonAddr, error) {
	b, err := base64.URLEncoding.Strict().DecodeString(strings.NewReplacer("+", "-", "/", "_").Replace(s))
	if err != nil || len(s) != 48 || crc16(b[:34]) != binary.BigEndian.Uint16(b[34:]) || (b[0] != 0x11 && b[0] != 0x51) || (b[1] != 0 && b[1] != 0xff) {
		return tonAddr{}, badAddr("TON")
	}
	return tonAddr{b[1], b[2:34], b[0] == 0x11}, nil
}
func (a tonAddr) String() string {
	b := append([]byte{0x51, a.wc}, a.id...)
	if a.bounce {
		b[0] = 0x11
	}
	return base64.URLEncoding.EncodeToString(binary.BigEndian.AppendUint16(b, crc16(b)))
}

type tonState struct {
	Balance json.RawMessage
	State   string `json:"account_state"`
	State2  string `json:"state"`
	Seq     uint32 `json:"seqno"`
}

func (s tonState) amount() *big.Int {
	n, ok := new(big.Int).SetString(strings.Trim(string(s.Balance), `"`), 10)
	if !ok || n.Sign() < 0 {
		return new(big.Int) // -1 or missing: never used
	}
	return n
}
func (t *Ton) ok(ctx context.Context, path string, in any, out any) error {
	var r struct {
		Ok     bool
		Result json.RawMessage
		Error  string
	}
	var err error
	if in == nil {
		err = t.get(ctx, path, &r)
	} else {
		err = t.post(ctx, path, in, &r)
	}
	if err == nil && !r.Ok {
		err = vague(r.Error, fmt.Errorf("the TON server refused: %.160s", r.Error))
	}
	if err == nil && json.Unmarshal(r.Result, out) != nil {
		err = t.unread()
	}
	return err
}
func (t *Ton) wallet(ctx context.Context, a string) (s tonState, err error) {
	err = t.ok(ctx, "/getWalletInformation?address="+a, nil, &s)
	return
}
func (t *Ton) Balance(ctx context.Context, a string) (*big.Int, error) {
	s, err := t.wallet(ctx, a)
	return s.amount(), err
}
func (t *Ton) Prepare(ctx context.Context, from, to, memo, amount string, _ *Token) (*Draft, error) {
	a, err := tonParse(to)
	if err != nil {
		return nil, err
	}
	if me, err := tonParse(from); err != nil || (bytes.Equal(me.id, a.id) && me.wc == a.wc) {
		return nil, errOwn
	}
	if err := plainMemo(memo, 60); err != nil {
		return nil, err
	}
	me, err := t.wallet(ctx, from)
	if err != nil {
		return nil, err
	}
	if a.bounce { // money sent back is only right where a contract is running
		var s tonState
		if err := t.ok(ctx, "/getAddressInformation?address="+to, nil, &s); err != nil {
			return nil, err
		}
		a.bounce = s.State2 == "active"
	}
	fee := ubig(20_000_000)
	n, err := spend(me.amount(), new(big.Int), fee, amount, 9, "TON")
	if err != nil {
		return nil, err
	}
	return &Draft{From: from, To: a.String(), Memo: memo, Amount: n, Fee: fee}, nil
}

type tonPlan struct{ seq, until uint32 }

func (t *Ton) Request(ctx context.Context, d *Draft) ([]byte, error) {
	me, err := t.wallet(ctx, d.From)
	if err != nil {
		return nil, err
	}
	a, err := tonParse(d.To)
	if err != nil {
		return nil, err
	}
	p := tonPlan{me.Seq, uint32(now().Unix()) + 300}
	d.x, d.Ref = p, fmt.Sprintf("%s %d %d", d.From, p.seq, p.until)
	return (&facts{}).u8(int(a.wc)).raw(a.id).u8(flag(a.bounce)).u64(d.Amount.Uint64()).u32(p.seq).u32(p.until).text(d.Memo).b, nil
}

// tonEnvelope is the message that wakes our wallet, carrying its code the first time.
func tonEnvelope(from string, ans []byte) (*cell, error) {
	pub, sig, pay, err := answer(ans, false)
	me, err2 := tonParse(from)
	if err != nil || err2 != nil || len(pay) < 15 {
		return nil, errors.New("the device returned an unusable signature")
	}
	signed := &cell{bits: bitText(sig) + bitText(pay[:14]), refs: []*cell{{bits: bitText(pay[14:])}}}
	out := &cell{bits: "1000100" + bitText([]byte{me.wc}) + bitText(me.id) + "0000"}
	if binary.BigEndian.Uint32(pay[8:]) == 0 {
		code, _ := base64.StdEncoding.DecodeString(tonCode)
		data := &cell{bits: strings.Repeat("0", 32) + bitText(pay[:4]) + bitText(pub) + "0"}
		out.bits, out.refs = out.bits+"11", []*cell{{bits: "00110", refs: []*cell{unboc(code), data}}}
	} else {
		out.bits += "0"
	}
	out.bits, out.refs = out.bits+"1", append(out.refs, signed)
	return out, nil
}
func (t *Ton) ID(d *Draft, ans []byte) (string, error) {
	c, err := tonEnvelope(d.From, ans)
	if err != nil {
		return "", err
	}
	h, _ := c.hash()
	return hex.EncodeToString(h), nil
}
func (t *Ton) Send(ctx context.Context, d *Draft, ans []byte) (string, error) {
	c, err := tonEnvelope(d.From, ans)
	if err != nil {
		return "", err
	}
	h, _ := c.hash()
	var r json.RawMessage
	return sent(hex.EncodeToString(h), t.ok(ctx, "/sendBoc", map[string]string{"boc": base64.StdEncoding.EncodeToString(c.boc())}, &r))
}
func (t *Ton) Confirmed(ctx context.Context, _, ref string) (bool, bool, error) {
	var from string
	var seq, until uint32
	if n, _ := fmt.Sscan(ref, &from, &seq, &until); n != 3 {
		return false, false, nil
	}
	s, err := t.wallet(ctx, from)
	if err != nil {
		return false, false, err
	}
	return s.Seq > seq || now().Unix() > int64(until)+300, s.Seq > seq, nil
}

/* ---- Cardano ---- */

type Ada struct{ web }

func NewAda(url string) *Ada { return &Ada{web{URL: url, Name: "Cardano"}} }

func adaAddr(s string) ([]byte, error) {
	b, ok := unbech32("addr", s)
	if !ok || !((len(b) == 57 && (b[0] == 0x01 || b[0] == 0x21)) || (len(b) == 29 && b[0] == 0x61)) {
		return nil, errors.New("this is not a Cardano wallet address. It starts with addr1")
	}
	return b, nil
}

type adaCoin struct {
	Hash   string `json:"tx_hash"`
	Index  uint16 `json:"tx_index"`
	Value  u64
	Assets []json.RawMessage `json:"asset_list"`
	Script json.RawMessage   `json:"reference_script"`
}
type adaInfo struct {
	Balance u64
	Coins   []adaCoin `json:"utxo_set"`
}

func (a *Ada) info(ctx context.Context, addr string) (adaInfo, error) {
	var r []adaInfo
	err := a.post(ctx, "/address_info", map[string]any{"_addresses": []string{addr}}, &r)
	if err != nil || len(r) == 0 {
		return adaInfo{}, err
	}
	return r[0], nil
}
func (a *Ada) Balance(ctx context.Context, addr string) (*big.Int, error) {
	r, err := a.info(ctx, addr)
	return r.Balance.big(), err
}

type adaPlan struct {
	coins  []adaCoin
	change uint64
}

func (a *Ada) Prepare(ctx context.Context, from, to, _, amount string, _ *Token) (*Draft, error) {
	const one = 1_000_000 // smallest amount the network carries, rounded up
	if _, err := adaAddr(to); err != nil {
		return nil, err
	}
	if to == from {
		return nil, errOwn
	}
	r, err := a.info(ctx, from)
	if err != nil {
		return nil, err
	}
	// Coins that carry tokens stay where they are, so that no token is lost.
	var c []adaCoin
	for _, x := range r.Coins {
		if len(x.Assets) == 0 && (len(x.Script) == 0 || string(x.Script) == "null") {
			c = append(c, x)
		}
	}
	sort.SliceStable(c, func(i, j int) bool { return c[i].Value > c[j].Value })
	c = c[:min(len(c), 20)]
	fee := func(n int) uint64 { return 155381 + 44*(272+38*uint64(n)) }
	all := uint64(0)
	for _, x := range c {
		all += uint64(x.Value)
	}
	if amount == "max" {
		n, err := spend(ubig(all), new(big.Int), ubig(fee(len(c))), amount, 6, "ADA")
		if err != nil {
			return nil, err
		}
		if n.Uint64() < one {
			return nil, errors.New("Cardano carries at least 1 ADA")
		}
		return &Draft{From: from, To: to, Amount: n, Fee: ubig(fee(len(c))), x: adaPlan{c, 0}}, nil
	}
	n, err := ParseUnits(amount, 6)
	if err != nil {
		return nil, err
	}
	if n.Cmp(ubig(one)) < 0 {
		return nil, errors.New("Cardano carries at least 1 ADA")
	}
	sum := new(big.Int)
	for i, x := range c {
		sum.Add(sum, x.Value.big())
		f := fee(i + 1)
		left := new(big.Int).Sub(new(big.Int).Sub(sum, n), ubig(f))
		if left.Cmp(ubig(one)) >= 0 {
			return &Draft{From: from, To: to, Amount: n, Fee: ubig(f), x: adaPlan{c[:i+1], left.Uint64()}}, nil
		}
	}
	f := ubig(fee(len(c)))
	left := new(big.Int).Sub(new(big.Int).Sub(ubig(all), n), f)
	if left.Sign() == 0 {
		return &Draft{From: from, To: to, Amount: n, Fee: f, x: adaPlan{c, 0}}, nil
	}
	if left.Sign() > 0 {
		return nil, errors.New("this would leave less than 1 ADA, which Cardano does not allow. Send a little less, or everything")
	}
	_, err = spend(ubig(all), new(big.Int), f, amount, 6, "ADA")
	return nil, err
}
func (a *Ada) Request(ctx context.Context, d *Draft) ([]byte, error) {
	var tip []struct {
		Slot uint64 `json:"abs_slot"`
	}
	if err := a.get(ctx, "/tip", &tip); err != nil {
		return nil, err
	}
	if len(tip) == 0 || tip[0].Slot == 0 {
		return nil, a.unread()
	}
	to, _ := adaAddr(d.To)
	p := d.x.(adaPlan)
	f := (&facts{}).text(string(to)).u64(d.Amount.Uint64()).u64(d.Fee.Uint64()).u64(tip[0].Slot + 3600).u64(p.change).u8(len(p.coins))
	for _, c := range p.coins {
		id, err := hex.DecodeString(c.Hash)
		if err != nil || len(id) != 32 {
			return nil, a.unread()
		}
		f.raw(id).u16(c.Index)
	}
	return f.b, nil
}
func adaEnvelope(ans []byte) (tx []byte, id string, err error) {
	pub, sig, pay, err := answer(ans, false)
	if err != nil {
		return nil, "", err
	}
	return slices.Concat([]byte{0x84}, pay, []byte{0xa1, 0, 0xd9, 1, 2, 0x81, 0x82, 0x58, 32}, pub, []byte{0x58, 64}, sig, []byte{0xf5, 0xf6}), hex.EncodeToString(blake2b(32, pay)), nil
}
func (a *Ada) ID(_ *Draft, ans []byte) (string, error) {
	_, id, err := adaEnvelope(ans)
	return id, err
}
func (a *Ada) Send(ctx context.Context, d *Draft, ans []byte) (string, error) {
	tx, id, err := adaEnvelope(ans)
	if err != nil {
		return "", err
	}
	_, err = a.ask(ctx, "POST", "/submittx", "application/cbor", tx)
	return sent(id, err)
}
func (a *Ada) Confirmed(ctx context.Context, h, _ string) (bool, bool, error) {
	var r []struct {
		N *int `json:"num_confirmations"`
	}
	err := a.post(ctx, "/tx_status", map[string]any{"_tx_hashes": []string{h}}, &r)
	return err == nil && len(r) > 0 && r[0].N != nil, true, err
}

/* ---- Kaspa ---- */

type Kas struct{ web }

func NewKas(url string) *Kas { return &Kas{web{URL: url, Name: "Kaspa"}} }

func kasAddr(s string) ([]byte, error) {
	b, ok := uncash("kaspa", s)
	if !ok || !((len(b) == 33 && (b[0] == 0 || b[0] == 8)) || (len(b) == 34 && b[0] == 1)) {
		return nil, errors.New("this is not a valid Kaspa address. It starts with kaspa:")
	}
	return b, nil
}
func (k *Kas) Balance(ctx context.Context, a string) (*big.Int, error) {
	var r struct{ Balance u64 }
	err := k.get(ctx, "/addresses/"+a+"/balance", &r)
	return r.Balance.big(), err
}

type kasPlan struct {
	id    []byte
	index uint32
	value uint64
}

// kasMass is what a payment weighs. Small outputs weigh a lot, to keep dust away.
func kasMass(in uint64, out ...uint64) uint64 {
	n := uint64(len(out))
	store := uint64(0)
	for _, v := range out {
		store += 1e12 / max(v, 1)
	}
	store -= min(store, 1e12/in)
	return max(212+52*n+360*n+1000, store, 4*(212+52*n))
}
func (k *Kas) Prepare(ctx context.Context, from, to, _, amount string, _ *Token) (*Draft, error) {
	const least = 20_000_000 // 0.2 KAS
	if _, err := kasAddr(to); err != nil {
		return nil, err
	}
	if to == from {
		return nil, errOwn
	}
	var u []struct {
		Outpoint struct {
			ID    string `json:"transactionId"`
			Index uint32
		}
		Entry struct{ Amount u64 } `json:"utxoEntry"`
	}
	if err := k.get(ctx, "/addresses/"+from+"/utxos", &u); err != nil {
		return nil, err
	}
	var est struct {
		Priority struct{ Feerate float64 } `json:"priorityBucket"`
	}
	if err := k.get(ctx, "/info/fee-estimate", &est); err != nil {
		return nil, err
	}
	rate := uint64(max(est.Priority.Feerate, 100)) + 1
	if rate > 100_000 {
		return nil, k.unread()
	}
	sort.SliceStable(u, func(i, j int) bool { return u[i].Entry.Amount < u[j].Entry.Amount })
	if len(u) == 0 {
		return nil, errors.New("you have no KAS")
	}
	try := func(i int, n uint64) (*Draft, error) {
		id, err := hex.DecodeString(u[i].Outpoint.ID)
		if err != nil || len(id) != 32 {
			return nil, k.unread()
		}
		in := uint64(u[i].Entry.Amount)
		if in == 0 {
			return nil, nil
		}
		fee := rate * kasMass(in, max(n, least))
		if n == 0 {
			if in < fee+least {
				return nil, nil
			}
			n = in - fee
		}
		if in < n || in-n < fee {
			return nil, nil
		}
		if left := in - n; left > least {
			if f := rate * kasMass(in, n, left-min(left-1, 2*fee)); left >= f+least {
				fee = f
			} else {
				fee = left
			}
		} else {
			fee = left
		}
		return &Draft{From: from, To: to, Amount: ubig(n), Fee: ubig(fee), x: kasPlan{id, u[i].Outpoint.Index, in}}, nil
	}
	n, last := uint64(0), len(u)-1
	if amount != "max" {
		v, err := ParseUnits(amount, 8)
		if err != nil {
			return nil, err
		}
		if !v.IsUint64() {
			return nil, errors.New("this amount is too large")
		}
		if n = v.Uint64(); n < least {
			return nil, errors.New("Kaspa carries amounts this small only at a high fee. Send at least 0.2 KAS")
		}
		for i := range u { // the smallest received amount that covers it
			if d, err := try(i, n); d != nil || err != nil {
				return d, err
			}
		}
	} else if d, err := try(last, 0); d != nil || err != nil {
		return d, err
	}
	return nil, fmt.Errorf("a Kaspa payment from this device spends one received amount at a time, and your largest is %s KAS", FormatUnits(u[last].Entry.Amount.big(), 8))
}
func (k *Kas) Request(_ context.Context, d *Draft) ([]byte, error) {
	to, err := kasAddr(d.To)
	if err != nil {
		return nil, err
	}
	p := d.x.(kasPlan)
	return (&facts{}).raw(to).raw(p.id).u32(p.index).u64(p.value).u64(d.Amount.Uint64()).u64(d.Fee.Uint64()).b, nil
}

type kasScript struct {
	Version int    `json:"version"`
	Script  string `json:"scriptPublicKey"`
}
type kasOut struct {
	Amount uint64    `json:"amount"`
	Script kasScript `json:"scriptPublicKey"`
}

func kasEnvelope(p kasPlan, ans []byte) (map[string]any, error) {
	_, sig, pay, err := answer(ans, true)
	if err != nil {
		return nil, err
	}
	var outs []kasOut
	for len(pay) > 9 && len(pay) >= 9+int(pay[8]) {
		n := 9 + int(pay[8])
		outs = append(outs, kasOut{binary.LittleEndian.Uint64(pay), kasScript{0, hex.EncodeToString(pay[9:n])}})
		pay = pay[n:]
	}
	return map[string]any{"version": 0, "lockTime": 0, "subnetworkId": strings.Repeat("0", 40), "outputs": outs, "inputs": []any{map[string]any{
		"previousOutpoint": map[string]any{"transactionId": hex.EncodeToString(p.id), "index": p.index},
		"signatureScript":  "41" + hex.EncodeToString(sig[:64]) + "01", "sequence": 0, "sigOpCount": 1}}}, nil
}
func (k *Kas) ID(d *Draft, ans []byte) (string, error) {
	_, _, pay, err := answer(ans, true)
	if err != nil {
		return "", err
	}
	return kasID(d.x.(kasPlan), pay), nil
}

// kasID is the hash over the payment without its signature. pay lists the outputs:
// amount, length of the script, script.
func kasID(p kasPlan, pay []byte) string {
	u64 := func(b []byte, v uint64) []byte { return binary.LittleEndian.AppendUint64(b, v) }
	var outs []byte
	n := uint64(0)
	for len(pay) > 9 && len(pay) >= 9+int(pay[8]) {
		end := 9 + int(pay[8])
		outs = append(append(outs, pay[:8]...), 0, 0) // version of the script
		outs = append(u64(outs, uint64(pay[8])), pay[9:end]...)
		pay, n = pay[end:], n+1
	}
	b := append(u64([]byte{0, 0}, 1), p.id...)
	b = binary.LittleEndian.AppendUint32(b, p.index)
	b = u64(u64(b, 0), 0) // the signature's place, empty, and the sequence
	b = append(u64(b, n), outs...)
	b = append(u64(b, 0), make([]byte, 20+8+8)...) // lock time, subnetwork, gas, extra data
	return hex.EncodeToString(blake2bKey([]byte("TransactionID"), 32, b))
}
func (k *Kas) Send(ctx context.Context, d *Draft, ans []byte) (string, error) {
	id, err := k.ID(d, ans)
	if err != nil {
		return "", err
	}
	tx, err := kasEnvelope(d.x.(kasPlan), ans)
	if err != nil {
		return "", err
	}
	var r struct {
		ID    string `json:"transactionId"`
		Error string
	}
	err = k.post(ctx, "/transactions", map[string]any{"transaction": tx}, &r)
	if err == nil && r.ID == "" {
		err = fmt.Errorf("Kaspa refused this payment: %.160s", r.Error)
		if r.Error == "" {
			err = k.unread()
		}
	}
	return sent(id, err)
}
func (k *Kas) Confirmed(ctx context.Context, h, _ string) (bool, bool, error) {
	var r struct {
		Accepted bool `json:"is_accepted"`
	}
	err := k.get(ctx, "/transactions/"+h+"?inputs=false&outputs=false", &r)
	if missing(err) {
		return false, false, nil
	}
	return err == nil && r.Accepted, true, err
}

/* ---- Zcash, public money only ---- */

type Zec struct{ chair }

func NewZec(url string) *Zec { return &Zec{chair{web{URL: url, Name: "Zcash"}}} }

const zecRules, zecSince = 0x77190ad9, 3_543_405 // the rule set in force and the block it began at

func zecAddr(s string) (kind int, id []byte, err error) {
	b, ok := unbase58check(b58, s, 22)
	if !ok || b[0] != 0x1c || (b[1] != 0xb8 && b[1] != 0xbd) {
		return 0, nil, errors.New("only public Zcash addresses, which start with t, can be used")
	}
	return flag(b[1] == 0xbd), b[2:], nil
}
func (z *Zec) Balance(ctx context.Context, a string) (*big.Int, error) {
	r, _, err := z.coins(ctx, a)
	n := new(big.Int)
	for _, c := range r {
		n.Add(n, c.Value.big())
	}
	return n, err
}

type zecPlan struct {
	coins  []chairCoin
	height uint64
}

func (z *Zec) Prepare(ctx context.Context, from, to, _, amount string, _ *Token) (*Draft, error) {
	if _, _, err := zecAddr(to); err != nil {
		return nil, err
	}
	if to == from {
		return nil, errOwn
	}
	all, tip, err := z.coins(ctx, from)
	if err != nil {
		return nil, err
	}
	if tip < zecSince {
		return nil, z.unread()
	}
	var c []chairCoin
	for _, x := range all {
		if x.Block > 0 {
			c = append(c, x)
		}
	}
	sort.SliceStable(c, func(i, j int) bool { return c[i].Value > c[j].Value })
	c = c[:min(len(c), 20)]
	fee := func(n int) uint64 { return 5000 * uint64(max(2, n)) }
	sum := new(big.Int)
	for _, x := range c {
		sum.Add(sum, x.Value.big())
	}
	n, err := spend(sum, new(big.Int), ubig(fee(len(c))), amount, 8, "ZEC")
	if err != nil {
		return nil, err
	}
	const dust = 546
	if n.Cmp(ubig(dust)) < 0 {
		return nil, errors.New("Zcash does not carry amounts this small")
	}
	f := fee(len(c))
	if amount != "max" {
		sum.SetInt64(0)
		for i, x := range c {
			sum.Add(sum, x.Value.big())
			f = fee(i + 1)
			if left := new(big.Int).Sub(sum, n); left.Cmp(ubig(f)) >= 0 {
				if left.Cmp(ubig(f+dust)) < 0 {
					f = left.Uint64()
				}
				c = c[:i+1]
				break
			}
		}
	}
	return &Draft{From: from, To: to, Amount: n, Fee: ubig(f), x: zecPlan{c, tip}}, nil
}
func (z *Zec) Request(_ context.Context, d *Draft) ([]byte, error) {
	kind, id, err := zecAddr(d.To)
	if err != nil {
		return nil, err
	}
	p := d.x.(zecPlan)
	f := (&facts{}).u8(kind).raw(id).u64(d.Amount.Uint64()).u64(d.Fee.Uint64()).u32(zecRules).u32(uint32(p.height) + 80).u8(len(p.coins))
	for _, c := range p.coins {
		o, err := c.point()
		if err != nil {
			return nil, z.unread()
		}
		f.raw(o).u64(uint64(c.Value))
	}
	return f.b, nil
}
func zecEnvelope(p zecPlan, ans []byte) ([]byte, error) {
	n := len(p.coins)
	head := 33 + 64*n
	if len(ans) < head+21 {
		return nil, errors.New("the device returned an unusable signature")
	}
	pub, pay := ans[:33], ans[head:]
	b := append(slices.Clone(pay[:20]), byte(n))
	for i, c := range p.coins {
		o, _ := c.point()
		rs := ans[33+64*i : 97+64*i]
		b = append(append(b, o...), pushSig(rs, 1, pub)...)
		b = append(b, 0xff, 0xff, 0xff, 0xff)
	}
	return append(append(b, pay[20:]...), 0, 0, 0), nil // nothing hidden
}

// pushSig is the unlocking script of an old-style address, with its length in front.
func pushSig(rs []byte, kind byte, pub []byte) []byte {
	d := append(der(rs[:32]), der(rs[32:])...)
	d = append(append([]byte{0x30, byte(len(d))}, d...), kind)
	return slices.Concat([]byte{byte(len(d) + 35), byte(len(d))}, d, []byte{33}, pub)
}
func (z *Zec) ID(d *Draft, ans []byte) (string, error) {
	p := d.x.(zecPlan)
	if _, err := zecEnvelope(p, ans); err != nil {
		return "", err
	}
	return zecID(p, ans[33+64*len(p.coins):]), nil
}

// zecID is the hash of ZIP 244 over a payment with nothing hidden. pay is its
// header of 20 bytes and its outputs, as the device wrote them.
func zecID(p zecPlan, pay []byte) string {
	h := func(tag string, in ...[]byte) []byte { return blake2bTag(tag, 32, slices.Concat(in...)) }
	var points, seqs []byte
	for _, c := range p.coins {
		o, _ := c.point()
		points, seqs = append(points, o...), append(seqs, 0xff, 0xff, 0xff, 0xff)
	}
	outs := pay[21:] // after how many there are
	id := blake2bTag("ZcashTxHash_"+string(pay[8:12]), 32, slices.Concat(h("ZTxIdHeadersHash", pay[:20]),
		h("ZTxIdTranspaHash", h("ZTxIdPrevoutHash", points), h("ZTxIdSequencHash", seqs), h("ZTxIdOutputsHash", outs)),
		h("ZTxIdSaplingHash"), h("ZTxIdOrchardHash")))
	slices.Reverse(id)
	return hex.EncodeToString(id)
}
func (z *Zec) Send(ctx context.Context, d *Draft, ans []byte) (string, error) {
	id, err := z.ID(d, ans)
	if err != nil {
		return "", err
	}
	tx, _ := zecEnvelope(d.x.(zecPlan), ans)
	_, err = z.push(ctx, tx)
	return sent(id, err)
}
func (z *Zec) Confirmed(ctx context.Context, h, _ string) (bool, bool, error) {
	ok, err := z.done(ctx, h)
	return ok, true, err
}

/* ---- Blockchair, for the networks without a simpler public server ---- */

type chair struct{ web }
type chairCoin struct {
	Block   int64  `json:"block_id"`
	Hash    string `json:"transaction_hash"`
	Index   uint32
	Value   u64
	Address string
}

func (c chairCoin) point() ([]byte, error) {
	if len(c.Hash) != 64 {
		return nil, errors.New("unreadable")
	}
	b, err := hex.DecodeString(c.Hash)
	slices.Reverse(b)
	return binary.LittleEndian.AppendUint32(b, c.Index), err
}

func (c *chair) data(ctx context.Context, path string, out any) (tip uint64, err error) {
	var r struct {
		Data    json.RawMessage
		Context struct{ State u64 }
	}
	if err = c.get(ctx, path, &r); err != nil {
		return
	}
	if s := string(r.Data); s != "null" && s != "[]" && s != "" && json.Unmarshal(r.Data, out) != nil {
		err = c.unread()
	}
	return uint64(r.Context.State), err
}

// coins of one address, and the height of the chain.
func (c *chair) coins(ctx context.Context, a string) ([]chairCoin, uint64, error) {
	var d map[string]struct{ Utxo []chairCoin }
	tip, err := c.data(ctx, "/dashboards/address/"+a+"?limit=0,100", &d)
	return d[a].Utxo, tip, err
}
func (c *chair) push(ctx context.Context, tx []byte) (string, error) {
	b, err := c.ask(ctx, "POST", "/push/transaction", "application/x-www-form-urlencoded", []byte("data="+hex.EncodeToString(tx)))
	if err != nil {
		return "", err
	}
	var r struct {
		Data struct {
			Hash string `json:"transaction_hash"`
		}
	}
	if json.Unmarshal(b, &r) != nil || len(r.Data.Hash) != 64 {
		return "", c.unread()
	}
	return r.Data.Hash, nil
}
func (c *chair) done(ctx context.Context, h string) (bool, error) {
	var d map[string]struct {
		Transaction struct {
			Block int64 `json:"block_id"`
		}
	}
	_, err := c.data(ctx, "/dashboards/transaction/"+h, &d)
	if missing(err) {
		err = nil
	}
	return d[h].Transaction.Block > 0, err
}
