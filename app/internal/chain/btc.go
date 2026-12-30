package chain

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	btcGap    = 20 // unused addresses in a row before a scan stops
	btcMaxIn  = 20 // what the device accepts in one payment
	btcDust   = 330
	btcFormat = 1
)

// Btc talks to an Esplora server (blockstream.info).
type Btc struct {
	URL  string
	Test bool
	c    http.Client
}

func NewBtc(url string, test bool) *Btc { return &Btc{URL: url, Test: test} }
func (b *Btc) hrp() string {
	if b.Test {
		return "tb"
	}
	return "bc"
}

func (b *Btc) get(ctx context.Context, path string, max int64) ([]byte, error) {
	return b.do(ctx, "GET", path, nil, max)
}
func (b *Btc) do(ctx context.Context, method, path string, body io.Reader, max int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, method, b.URL+path, body)
	if err != nil {
		return nil, err
	}
	res, err := b.c.Do(r)
	if err != nil {
		return nil, errors.New("cannot reach the Bitcoin network. Check your internet connection")
	}
	defer res.Body.Close()
	d, err := io.ReadAll(io.LimitReader(res.Body, max+1))
	switch {
	case err != nil:
		return nil, errors.New("the Bitcoin server broke off its answer")
	case res.StatusCode == 429:
		return nil, errors.New("the Bitcoin server is limiting requests. Wait a minute and try again")
	case res.StatusCode != 200:
		return nil, fmt.Errorf("the Bitcoin server refused: %.120s", strings.TrimSpace(string(d)))
	case int64(len(d)) > max:
		return nil, errors.New("the Bitcoin server sent too much data")
	}
	return d, nil
}
func (b *Btc) json(ctx context.Context, path string, v any) error {
	d, err := b.get(ctx, path, 4<<20)
	if err == nil && json.Unmarshal(d, v) != nil {
		err = errors.New("the Bitcoin server sent an unreadable answer")
	}
	return err
}

/* ---- addresses ---- */

const bech = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

func polymod(v []byte) uint32 {
	c := uint32(1)
	for _, x := range v {
		t := c >> 25
		c = (c&0x1ffffff)<<5 ^ uint32(x)
		for i, g := range [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3} {
			if t>>i&1 == 1 {
				c ^= g
			}
		}
	}
	return c
}
func expand(hrp string) (o []byte) {
	for _, c := range []byte(hrp) {
		o = append(o, c>>5)
	}
	o = append(o, 0)
	for _, c := range []byte(hrp) {
		o = append(o, c&31)
	}
	return
}
func regroup(in []byte, from, to uint, pad bool) ([]byte, bool) {
	var acc, n uint
	var o []byte
	for _, v := range in {
		acc, n = acc<<from|uint(v), n+from
		for n >= to {
			n -= to
			o = append(o, byte(acc>>n&(1<<to-1)))
		}
		acc &= 1<<n - 1
	}
	if pad {
		if n > 0 {
			o = append(o, byte(acc<<(to-n)))
		}
		return o, true
	}
	return o, n < from && acc == 0
}
func bechConst(version byte) uint32 {
	if version == 0 {
		return 1
	}
	return 0x2bc830a3
}
func segwitAddress(hrp string, version byte, prog []byte) string {
	d, _ := regroup(prog, 8, 5, true)
	d = append([]byte{version}, d...)
	c := polymod(append(append(expand(hrp), d...), 0, 0, 0, 0, 0, 0)) ^ bechConst(version)
	for i := 0; i < 6; i++ {
		d = append(d, byte(c>>(5*(5-i))&31))
	}
	s := hrp + "1"
	for _, v := range d {
		s += string(bech[v])
	}
	return s
}

// Script turns an address into the output script that pays it.
func (b *Btc) Script(addr string) ([]byte, error) {
	bad := errors.New("this is not a valid Bitcoin address")
	if b.Test {
		bad = errors.New("this is not a valid Bitcoin test address")
	}
	low := strings.ToLower(addr)
	if low == addr || strings.ToUpper(addr) == addr {
		if rest, ok := strings.CutPrefix(low, b.hrp()+"1"); ok {
			var d []byte
			for _, c := range []byte(rest) {
				i := strings.IndexByte(bech, c)
				if i < 0 {
					return nil, bad
				}
				d = append(d, byte(i))
			}
			if len(low) > 90 || len(d) < 8 || polymod(append(expand(b.hrp()), d...)) != bechConst(d[0]) {
				return nil, bad
			}
			p, ok := regroup(d[1:len(d)-6], 5, 8, false)
			switch {
			case !ok:
				return nil, bad
			case d[0] == 0 && (len(p) == 20 || len(p) == 32):
				return append([]byte{0, byte(len(p))}, p...), nil
			case d[0] == 1 && len(p) == 32:
				return append([]byte{0x51, 32}, p...), nil
			}
			return nil, errors.New("this kind of Bitcoin address is not supported")
		}
	}
	n := new(big.Int)
	for _, c := range addr {
		i := strings.IndexRune(b58, c)
		if i < 0 || len(addr) > 35 {
			return nil, bad
		}
		n.Add(n.Mul(n, big.NewInt(58)), big.NewInt(int64(i)))
	}
	if n.BitLen() > 200 {
		return nil, bad
	}
	r := n.FillBytes(make([]byte, 25))
	if Base58(r) != addr || !bytes.Equal(sha256d(r[:21])[:4], r[21:]) {
		return nil, bad
	}
	pkh, sh := byte(0), byte(5)
	if b.Test {
		pkh, sh = 0x6f, 0xc4
	}
	switch r[0] {
	case pkh:
		return append(append([]byte{0x76, 0xa9, 20}, r[1:21]...), 0x88, 0xac), nil
	case sh:
		return append(append([]byte{0xa9, 20}, r[1:21]...), 0x87), nil
	}
	return nil, bad
}

/* ---- account ---- */

type key struct {
	addr string
	pub  []byte
}

// BtcAccount follows one account from its public data. It can find every
// address and payment, and can spend nothing.
type BtcAccount struct {
	b          *Btc
	branch     [2]struct{ pub, code []byte } // 0 receiving, 1 change
	mu         sync.Mutex
	keys       [2][]key
	used       [2]int // one past the last used index
	full       time.Time
	coins      []Coin
	total      *big.Int
	incomplete bool
}

// Coin is an unspent output we own.
type Coin struct {
	Txid         string
	Vout         uint32
	Value        uint64
	Chain, Index uint32
	Confirmed    bool
}

// Account takes what the device exports: public key 33, chain code 32.
func (b *Btc) Account(d []byte) (*BtcAccount, error) {
	if len(d) != 65 {
		return nil, errors.New("the device sent an unreadable Bitcoin account")
	}
	a := &BtcAccount{b: b}
	for i := range a.branch {
		p, c, err := childPub(d[:33], d[33:], uint32(i))
		if err != nil {
			return nil, err
		}
		a.branch[i].pub, a.branch[i].code = p, c
	}
	return a, nil
}
func (a *BtcAccount) key(chain, i int) (key, error) {
	for len(a.keys[chain]) <= i {
		p, _, err := childPub(a.branch[chain].pub, a.branch[chain].code, uint32(len(a.keys[chain])))
		if err != nil {
			return key{}, err
		}
		a.keys[chain] = append(a.keys[chain], key{segwitAddress(a.b.hrp(), 0, hash160(p)), p})
	}
	return a.keys[chain][i], nil
}

// Receive is the first address nobody has paid yet, and its index.
func (a *BtcAccount) Receive() (string, uint32, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	k, err := a.key(0, a.used[0])
	return k.addr, uint32(a.used[0]), err
}

// Change returns our change address number i.
func (a *BtcAccount) Change(i int) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	k, _ := a.key(1, i)
	return k.addr
}

// Owns tells whether this account has used or shown an address.
func (a *BtcAccount) Owns(addr string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, l := range a.keys {
		for _, k := range l {
			if k.addr == addr {
				return true
			}
		}
	}
	return false
}

// Refresh updates coins and balance. Every ten minutes it looks past the known
// addresses for ones another wallet with the same words may have used.
func (a *BtcAccount) Refresh(ctx context.Context) (*big.Int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	gap := 2
	if time.Since(a.full) > 10*time.Minute {
		gap = btcGap
	}
	type stats struct {
		Funded uint64 `json:"funded_txo_count"`
		Spent  uint64 `json:"spent_txo_count"`
	}
	used, coins, total := a.used, []Coin{}, new(big.Int)
	for c := range used {
		for i := 0; i < used[c]+gap; i++ {
			k, err := a.key(c, i)
			if err != nil {
				return nil, err
			}
			var s struct {
				Chain   stats `json:"chain_stats"`
				Mempool stats `json:"mempool_stats"`
			}
			if err := a.b.json(ctx, "/address/"+k.addr, &s); err != nil {
				return nil, err
			}
			in, out := s.Chain.Funded+s.Mempool.Funded, s.Chain.Spent+s.Mempool.Spent
			if in > 0 && i >= used[c] {
				used[c] = i + 1
			}
			if in == out {
				continue
			}
			var u []struct {
				Txid   string
				Vout   uint32
				Value  uint64
				Status struct{ Confirmed bool }
			}
			if err := a.b.json(ctx, "/address/"+k.addr+"/utxo", &u); err != nil {
				return nil, err
			}
			for _, x := range u {
				if len(x.Txid) != 64 || x.Value > 21e14 {
					return nil, errors.New("the Bitcoin server sent an unreadable answer")
				}
				coins = append(coins, Coin{x.Txid, x.Vout, x.Value, uint32(c), uint32(i), x.Status.Confirmed})
				total.Add(total, new(big.Int).SetUint64(x.Value))
			}
		}
	}
	if gap == btcGap {
		a.full = time.Now()
	}
	a.used, a.coins, a.total = used, coins, total
	return new(big.Int).Set(total), nil
}

/* ---- payments ---- */

type BtcTx struct {
	a      *BtcAccount
	In     []Coin
	pubs   [][]byte
	To     []byte // script
	Amount uint64
	Change uint64 // 0: none
	index  uint32
	Fee    uint64
	swap   bool // change first, so that its place tells nothing
}

func outSize(script []byte) uint64 { return 9 + uint64(len(script)) }

// Prepare picks coins and a fee for confirmation within about three blocks.
func (a *BtcAccount) Prepare(ctx context.Context, to, amount string) (*BtcTx, error) {
	script, err := a.b.Script(to)
	if err != nil {
		return nil, err
	}
	bal, err := a.Refresh(ctx)
	if err != nil {
		return nil, err
	}
	var est map[string]float64
	if err := a.b.json(ctx, "/fee-estimates", &est); err != nil {
		return nil, err
	}
	rate := est["3"]
	if rate < 1 {
		rate = 1
	}
	if rate > 2000 {
		return nil, errors.New("the Bitcoin server asks for an absurd fee. Try again later")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, k := range slices.Concat(a.keys[0], a.keys[1]) {
		if s, _ := a.b.Script(k.addr); bytes.Equal(s, script) {
			return nil, errors.New("this is your own address")
		}
	}
	// Our own change can be spent at once. Money from others waits for a block.
	var c []Coin
	for _, x := range a.coins {
		if x.Confirmed || x.Chain == 1 {
			c = append(c, x)
		}
	}
	sort.SliceStable(c, func(i, j int) bool { return c[i].Value > c[j].Value })
	fee := func(in int, change bool) uint64 {
		size := 11 + 68*uint64(in) + outSize(script)
		if change {
			size += 31
		}
		return uint64(float64(size)*rate) + 1
	}
	t := &BtcTx{a: a, To: script, index: uint32(a.used[1])}
	var sum uint64
	if amount == "max" {
		if len(c) > btcMaxIn {
			c = c[:btcMaxIn]
		}
		for _, x := range c {
			sum += x.Value
		}
		t.In, t.Fee = c, fee(len(c), false)
		if len(c) == 0 || sum < t.Fee+btcDust {
			return nil, fmt.Errorf("you have %s BTC ready to spend, which does not cover the fee", FormatUnits(new(big.Int).SetUint64(sum), 8))
		}
		t.Amount = sum - t.Fee
	} else {
		n, err := ParseUnits(amount, 8)
		if err != nil {
			return nil, err
		}
		if n.Cmp(bal) > 0 {
			return nil, fmt.Errorf("you have %s BTC, which is less than this amount", FormatUnits(bal, 8))
		}
		if t.Amount = n.Uint64(); t.Amount < btcDust+216 {
			return nil, errors.New("Bitcoin does not carry amounts this small. Send at least 0.00000546 BTC")
		}
		for _, x := range c {
			if len(t.In) == btcMaxIn {
				return nil, errors.New("this needs more than 20 small coins at once. Send a smaller amount first")
			}
			t.In, sum = append(t.In, x), sum+x.Value
			if f := fee(len(t.In), false); sum >= t.Amount+f {
				t.Fee = sum - t.Amount
				if g := fee(len(t.In), true); sum >= t.Amount+g+btcDust {
					t.Fee, t.Change = g, sum-t.Amount-g
				}
				break
			}
		}
		if t.Fee == 0 {
			return nil, errors.New("not enough Bitcoin ready to spend for this amount and its fee. New payments must confirm first")
		}
	}
	for _, x := range t.In {
		k, err := a.key(int(x.Chain), int(x.Index))
		if err != nil {
			return nil, err
		}
		t.pubs = append(t.pubs, k.pub)
	}
	t.swap = t.Change > 0 && sha256d([]byte(t.In[0].Txid + to))[0]&1 == 1
	return t, nil
}

func outpoint(c Coin) []byte {
	b, _ := hex.DecodeString(c.Txid)
	slices.Reverse(b)
	return binary.LittleEndian.AppendUint32(b, c.Vout)
}

// Request is what the device reads. It builds and hashes the payment itself.
func (t *BtcTx) Request() []byte {
	b := []byte{btcFormat, byte(len(t.In))}
	for _, c := range t.In {
		b = append(append(b, outpoint(c)...), byte(c.Chain))
		b = binary.LittleEndian.AppendUint32(b, c.Index)
	}
	pay := binary.LittleEndian.AppendUint64(nil, t.Amount)
	pay = append(append(pay, 0, byte(len(t.To))), t.To...)
	if t.Change == 0 {
		return append(append(b, 1), pay...)
	}
	ch := append(binary.LittleEndian.AppendUint64(nil, t.Change), 1)
	ch = binary.LittleEndian.AppendUint32(ch, t.index)
	if t.swap {
		pay, ch = ch, pay
	}
	return append(append(append(b, 2), pay...), ch...)
}

// Previous fetches the transaction that created coin i, without witness data,
// and checks that it is the right one.
func (t *BtcTx) Previous(ctx context.Context, i int) ([]byte, error) {
	d, err := t.a.b.get(ctx, "/tx/"+t.In[i].Txid+"/raw", 4<<20)
	if err != nil {
		return nil, err
	}
	s, err := strip(d)
	if err != nil || !bytes.Equal(sha256d(s), outpoint(t.In[i])[:32]) {
		return nil, errors.New("the Bitcoin server sent the wrong transaction")
	}
	return s, nil
}
func strip(d []byte) (out []byte, err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("unreadable transaction")
		}
	}()
	if d[4] != 0 {
		return d, nil // no witness
	}
	p := 6
	num := func() int {
		switch v := int(d[p]); v {
		case 0xfd:
			p += 3
			return int(binary.LittleEndian.Uint16(d[p-2:]))
		case 0xfe:
			p += 5
			return int(binary.LittleEndian.Uint32(d[p-4:]))
		case 0xff:
			panic("too long")
		default:
			p++
			return v
		}
	}
	for n := num(); n > 0; n-- {
		p += 36
		l := num()
		p += l + 4
	}
	for n := num(); n > 0; n-- {
		p += 8
		l := num()
		p += l
	}
	return slices.Concat(d[:4], d[6:p], d[len(d)-4:]), nil
}

func (t *BtcTx) outputs() []byte {
	put := func(v uint64, s []byte) []byte {
		return append(append(binary.LittleEndian.AppendUint64(nil, v), byte(len(s))), s...)
	}
	pay := put(t.Amount, t.To)
	if t.Change == 0 {
		return pay
	}
	k, _ := t.a.key(1, int(t.index))
	ch := put(t.Change, append([]byte{0, 20}, hash160(k.pub)...))
	if t.swap {
		return append(ch, pay...)
	}
	return append(pay, ch...)
}

// Broadcast checks every signature against our own reading of the payment,
// which would catch a device or a server that changed anything, and sends it.
func (t *BtcTx) Broadcast(ctx context.Context, sig []byte) (string, error) {
	bad := errors.New("the device returned an unusable signature")
	if len(sig) != 97*len(t.In) {
		return "", bad
	}
	seq := []byte{0xfd, 0xff, 0xff, 0xff}
	var points, seqs []byte
	for _, c := range t.In {
		points, seqs = append(points, outpoint(c)...), append(seqs, seq...)
	}
	outs := t.outputs()
	n := byte(1)
	if t.Change > 0 {
		n = 2
	}
	core := []byte{2, 0, 0, 0}
	ins, wit := []byte{byte(len(t.In))}, []byte{}
	for i, c := range t.In {
		pub, rs := sig[97*i:97*i+33], sig[97*i+33:97*i+97]
		h := slices.Concat(core, sha256d(points), sha256d(seqs), outpoint(c), []byte{25, 0x76, 0xa9, 20}, hash160(t.pubs[i]), []byte{0x88, 0xac})
		h = append(append(binary.LittleEndian.AppendUint64(h, c.Value), seq...), sha256d(outs)...)
		h = append(h, 0, 0, 0, 0, 1, 0, 0, 0)
		if !bytes.Equal(pub, t.pubs[i]) || !verify(pub, sha256d(h), rs) {
			return "", bad
		}
		ins = append(append(append(ins, outpoint(c)...), 0), seq...)
		d := append(der(rs[:32]), der(rs[32:])...)
		d = append(append([]byte{0x30, byte(len(d))}, d...), 1)
		wit = append(append(append(wit, 2, byte(len(d))), d...), 33)
		wit = append(wit, pub...)
	}
	body := slices.Concat(ins, []byte{n}, outs)
	id := sha256d(slices.Concat(core, body, []byte{0, 0, 0, 0}))
	slices.Reverse(id)
	raw := slices.Concat(core, []byte{0, 1}, body, wit, []byte{0, 0, 0, 0})
	r, err := t.a.b.do(ctx, "POST", "/tx", strings.NewReader(hex.EncodeToString(raw)), 1<<16)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(string(r)) != hex.EncodeToString(id) {
		return "", errors.New("the Bitcoin server gave an unexpected answer. Check your activity before you try again")
	}
	return hex.EncodeToString(id), nil
}
func der(n []byte) []byte {
	b := new(big.Int).SetBytes(n).Bytes()
	if b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return append([]byte{2, byte(len(b))}, b...)
}

func (b *Btc) Confirmed(ctx context.Context, id string) (bool, error) {
	var s struct{ Confirmed bool }
	err := b.json(ctx, "/tx/"+id+"/status", &s)
	return s.Confirmed, err
}
