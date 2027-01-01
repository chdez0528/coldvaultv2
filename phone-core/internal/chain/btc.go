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
	btcFormat = 1
)

// btcKind is what sets the coins of this family apart.
type btcKind struct {
	name, sym  string
	hrp        string // of its segwit addresses; "": it has none
	cash       string // prefix of its new-style addresses
	pkh, sh    byte
	old        bool // our own addresses are old-style ones
	hash       byte // signature kind
	low, high  float64
	dust, tiny uint64 // smallest change and smallest payment
}

var (
	kindBtc  = btcKind{name: "Bitcoin", sym: "BTC", hrp: "bc", sh: 5, hash: 1, low: 1, high: 2000, dust: 330, tiny: 546}
	kindTest = btcKind{name: "Bitcoin test", sym: "BTC", hrp: "tb", pkh: 0x6f, sh: 0xc4, hash: 1, low: 1, high: 2000, dust: 330, tiny: 546}
	kindLtc  = btcKind{name: "Litecoin", sym: "LTC", hrp: "ltc", pkh: 0x30, sh: 0x32, hash: 1, low: 1, high: 2000, dust: 330, tiny: 5460}
	kindDoge = btcKind{name: "Dogecoin", sym: "DOGE", pkh: 0x1e, sh: 0x16, old: true, hash: 1, low: 1000, high: 1e6, dust: 1e6, tiny: 1e6}
	kindBch  = btcKind{name: "Bitcoin Cash", sym: "BCH", cash: "bitcoincash", pkh: 0, sh: 5, old: true, hash: 0x41, low: 1, high: 200, dust: 546, tiny: 546}
)

// Btc talks to an Esplora server (blockstream.info), or to Blockchair for
// Dogecoin and Bitcoin Cash.
type Btc struct {
	URL   string
	Test  bool
	k     btcKind
	chair *chair
	c     http.Client
}

func NewBtc(url string, test bool) *Btc {
	if test {
		return &Btc{URL: url, Test: test, k: kindTest}
	}
	return &Btc{URL: url, k: kindBtc}
}
func NewLtc(url string) *Btc { return &Btc{URL: url, k: kindLtc} }
func NewDoge(url string) *Btc {
	return &Btc{k: kindDoge, chair: &chair{web{URL: url, Name: "Dogecoin"}}}
}
func NewBch(url string) *Btc {
	return &Btc{k: kindBch, chair: &chair{web{URL: url, Name: "Bitcoin Cash"}}}
}
func (b *Btc) Symbol() string { return b.k.sym }

// address of one of our own keys.
func (b *Btc) address(pub []byte) string {
	switch h := hash160(pub); {
	case b.k.cash != "":
		return cashaddr(b.k.cash, append([]byte{0}, h...))
	case b.k.old:
		return base58check(append([]byte{b.k.pkh}, h...))
	default:
		return segwitAddress(b.k.hrp, 0, h)
	}
}
func payHash(h []byte) []byte   { return slices.Concat([]byte{0x76, 0xa9, 20}, h, []byte{0x88, 0xac}) }
func payScript(h []byte) []byte { return slices.Concat([]byte{0xa9, 20}, h, []byte{0x87}) }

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
	res, err := fetch(&b.c, r, "cannot reach the "+b.k.name+" network. Check your internet connection")
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	d, err := io.ReadAll(io.LimitReader(res.Body, max+1))
	switch {
	case err != nil:
		return nil, &Unclear{errors.New("the " + b.k.name + " server broke off its answer")}
	case res.StatusCode == 429:
		return nil, errors.New("the " + b.k.name + " server is limiting requests. Wait a minute and try again")
	case res.StatusCode != 200:
		return nil, unsure(res.StatusCode, fmt.Errorf("the %s server refused: %.120s", b.k.name, strings.TrimSpace(string(d))))
	case int64(len(d)) > max:
		return nil, errors.New("the " + b.k.name + " server sent too much data")
	}
	return d, nil
}
func (b *Btc) json(ctx context.Context, path string, v any) error {
	d, err := b.get(ctx, path, 4<<20)
	if err == nil && json.Unmarshal(d, v) != nil {
		err = errors.New("the " + b.k.name + " server sent an unreadable answer")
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
	bad := badAddr(b.k.name)
	if b.k.cash != "" {
		low := strings.TrimPrefix(strings.ToLower(addr), b.k.cash+":")
		if p, ok := uncash(b.k.cash, b.k.cash+":"+low); ok && len(p) == 21 && (p[0] == 0 || p[0] == 8) {
			if p[0] == 8 {
				return payScript(p[1:]), nil
			}
			return payHash(p[1:]), nil
		}
	}
	low := strings.ToLower(addr)
	if b.k.hrp != "" && (low == addr || strings.ToUpper(addr) == addr) {
		if rest, ok := strings.CutPrefix(low, b.k.hrp+"1"); ok {
			var d []byte
			for _, c := range []byte(rest) {
				i := strings.IndexByte(bech, c)
				if i < 0 {
					return nil, bad
				}
				d = append(d, byte(i))
			}
			if len(low) > 90 || len(d) < 8 || polymod(append(expand(b.k.hrp), d...)) != bechConst(d[0]) {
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
			return nil, errors.New("this kind of " + b.k.name + " address is not supported")
		}
	}
	r, ok := unbase58check(b58, addr, 21)
	if ok && r[0] == b.k.pkh {
		return payHash(r[1:]), nil
	}
	if ok && r[0] == b.k.sh {
		return payScript(r[1:]), nil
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
		return nil, errors.New("the device sent an unreadable " + b.k.name + " account")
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
		a.keys[chain] = append(a.keys[chain], key{a.b.address(p), p})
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

// btcMost is how many addresses of each kind are looked at. Without an end, a server
// that calls every address used would keep the app asking for ever.
const btcMost = 2000

func (b *Btc) tooMany() error {
	return errors.New("the " + b.k.name + " server reports more used addresses than this app follows")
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
	if a.b.chair != nil {
		return a.refreshChair(ctx, gap)
	}
	type stats struct {
		Funded uint64 `json:"funded_txo_count"`
		Spent  uint64 `json:"spent_txo_count"`
	}
	used, coins, total := a.used, []Coin{}, new(big.Int)
	for c := range used {
		for i := 0; i < used[c]+gap; i++ {
			if i >= btcMost {
				return nil, a.b.tooMany()
			}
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
					return nil, errors.New("the " + a.b.k.name + " server sent an unreadable answer")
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

// refreshChair does the same with few questions, because Blockchair allows few.
func (a *BtcAccount) refreshChair(ctx context.Context, gap int) (*big.Int, error) {
	used, done := a.used, [2]int{}
	coins, total := []Coin{}, new(big.Int)
	for {
		where := map[string][2]int{}
		var list []string
		for c := range used {
			for ; done[c] < used[c]+gap && len(list) < 100; done[c]++ {
				if done[c] >= btcMost {
					return nil, a.b.tooMany()
				}
				k, err := a.key(c, done[c])
				if err != nil {
					return nil, err
				}
				s := strings.TrimPrefix(k.addr, a.b.k.cash+":")
				where[s] = [2]int{c, done[c]}
				list = append(list, s)
			}
		}
		if len(list) == 0 {
			break
		}
		var d struct {
			Addresses map[string]struct {
				Outputs uint64 `json:"output_count"`
			}
			Utxo []chairCoin
		}
		if _, err := a.b.chair.data(ctx, "/dashboards/addresses/"+strings.Join(list, ",")+"?limit=0,100", &d); err != nil {
			return nil, err
		}
		for s, v := range d.Addresses {
			if at, ok := where[s]; ok && v.Outputs > 0 {
				used[at[0]] = max(used[at[0]], at[1]+1)
			}
		}
		for _, x := range d.Utxo {
			at, ok := where[x.Address]
			if !ok || len(x.Hash) != 64 {
				return nil, a.b.chair.unread()
			}
			used[at[0]] = max(used[at[0]], at[1]+1)
			coins = append(coins, Coin{x.Hash, x.Index, uint64(x.Value), uint32(at[0]), uint32(at[1]), x.Block > 0})
			total.Add(total, x.Value.big())
		}
	}
	if gap == btcGap {
		a.full = time.Now()
	}
	a.used, a.coins, a.total = used, coins, total
	return new(big.Int).Set(total), nil
}

// rate is the fee per byte for confirmation within about three blocks.
func (b *Btc) rate(ctx context.Context) (float64, error) {
	var rate float64
	if b.chair != nil {
		var d struct {
			Fee float64 `json:"suggested_transaction_fee_per_byte_sat"`
		}
		if _, err := b.chair.data(ctx, "/stats", &d); err != nil {
			return 0, err
		}
		rate = min(d.Fee, b.k.high) // these networks are never full; the suggestion only follows habits
	} else if b.k.sym == "LTC" { // litecoinspace.org has its own list
		var d struct {
			Fee float64 `json:"halfHourFee"`
		}
		if err := b.json(ctx, "/v1/fees/recommended", &d); err != nil {
			return 0, err
		}
		rate = d.Fee
	} else {
		var est map[string]float64
		if err := b.json(ctx, "/fee-estimates", &est); err != nil {
			return 0, err
		}
		rate = est["3"]
	}
	if rate > b.k.high {
		return 0, errors.New("the " + b.k.name + " server asks for an absurd fee. Try again later")
	}
	return max(rate, b.k.low), nil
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
	rate, err := a.b.rate(ctx)
	if err != nil {
		return nil, err
	}
	kind := a.b.k
	base, each, back := uint64(11), uint64(68), uint64(31)
	if kind.old {
		base, each, back = 10, 148, 34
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
		size := base + each*uint64(in) + outSize(script)
		if change {
			size += back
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
		if len(c) == 0 || sum < t.Fee+kind.dust {
			return nil, fmt.Errorf("you have %s %s ready to spend, which does not cover the fee", FormatUnits(ubig(sum), 8), kind.sym)
		}
		t.Amount = sum - t.Fee
	} else {
		n, err := ParseUnits(amount, 8)
		if err != nil {
			return nil, err
		}
		if n.Cmp(bal) > 0 {
			return nil, fmt.Errorf("you have %s %s, which is less than this amount", FormatUnits(bal, 8), kind.sym)
		}
		if t.Amount = n.Uint64(); t.Amount < kind.tiny {
			return nil, fmt.Errorf("%s does not carry amounts this small. Send at least %s %s", kind.name, FormatUnits(ubig(kind.tiny), 8), kind.sym)
		}
		for _, x := range c {
			if len(t.In) == btcMaxIn {
				return nil, errors.New("this needs more than 20 small coins at once. Send a smaller amount first")
			}
			t.In, sum = append(t.In, x), sum+x.Value
			if f := fee(len(t.In), false); sum >= t.Amount+f {
				t.Fee = sum - t.Amount
				if g := fee(len(t.In), true); sum >= t.Amount+g+kind.dust {
					t.Fee, t.Change = g, sum-t.Amount-g
				}
				break
			}
		}
		if t.Fee == 0 {
			return nil, errors.New("not enough " + kind.name + " ready to spend for this amount and its fee. New payments must confirm first")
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
	d, err := t.a.b.raw(ctx, t.In[i].Txid)
	if err != nil {
		return nil, err
	}
	s, err := strip(d)
	if err != nil || !bytes.Equal(sha256d(s), outpoint(t.In[i])[:32]) {
		return nil, errors.New("the " + t.a.b.k.name + " server sent the wrong transaction")
	}
	return s, nil
}
func (b *Btc) raw(ctx context.Context, id string) ([]byte, error) {
	if b.chair == nil {
		return b.get(ctx, "/tx/"+id+"/raw", 4<<20)
	}
	var d map[string]struct {
		Raw string `json:"raw_transaction"`
	}
	if _, err := b.chair.data(ctx, "/raw/transaction/"+id, &d); err != nil {
		return nil, err
	}
	return hex.DecodeString(d[id].Raw)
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
	script, _ := t.a.b.Script(k.addr)
	ch := put(t.Change, script)
	if t.swap {
		return append(ch, pay...)
	}
	return append(pay, ch...)
}

// finish checks every signature against our own reading of the payment, which
// would catch a device or a server that changed anything, and puts it together.
func (t *BtcTx) finish(sig []byte) (raw []byte, txid string, err error) {
	bad := errors.New("the device returned an unusable signature")
	if len(sig) != 97*len(t.In) {
		return nil, "", bad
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
	k := t.a.b.k
	for i, c := range t.In {
		pub, rs := sig[97*i:97*i+33], sig[97*i+33:97*i+97]
		own := append([]byte{25}, payHash(hash160(t.pubs[i]))...)
		var h []byte
		if k.old && k.hash == 1 { // Dogecoin: the whole payment, with only this input filled in
			h = append(h, core...)
			h = append(h, byte(len(t.In)))
			for j, x := range t.In {
				h = append(h, outpoint(x)...)
				if j == i {
					h = append(h, own...)
				} else {
					h = append(h, 0)
				}
				h = append(h, seq...)
			}
			h = append(append(h, n), outs...)
		} else {
			h = slices.Concat(core, sha256d(points), sha256d(seqs), outpoint(c), own)
			h = append(append(binary.LittleEndian.AppendUint64(h, c.Value), seq...), sha256d(outs)...)
		}
		h = append(h, 0, 0, 0, 0, k.hash, 0, 0, 0)
		if !bytes.Equal(pub, t.pubs[i]) || !verify(pub, sha256d(h), rs) {
			return nil, "", bad
		}
		unlock := pushSig(rs, k.hash, pub)
		if k.old {
			ins = append(append(append(ins, outpoint(c)...), unlock...), seq...)
			continue
		}
		ins = append(append(append(ins, outpoint(c)...), 0), seq...)
		wit = append(append(wit, 2), unlock[1:]...)
	}
	body := slices.Concat(ins, []byte{n}, outs)
	whole := slices.Concat(core, body, []byte{0, 0, 0, 0})
	id := sha256d(whole)
	slices.Reverse(id)
	raw = whole
	if !k.old {
		raw = slices.Concat(core, []byte{0, 1}, body, wit, []byte{0, 0, 0, 0})
	}
	return raw, hex.EncodeToString(id), nil
}

// ID is the payment's number, known before it is sent.
func (t *BtcTx) ID(sig []byte) (string, error) { _, id, err := t.finish(sig); return id, err }

func (t *BtcTx) Broadcast(ctx context.Context, sig []byte) (string, error) {
	raw, want, err := t.finish(sig)
	if err != nil {
		return "", err
	}
	var got string
	if t.a.b.chair != nil {
		got, err = t.a.b.chair.push(ctx, raw)
	} else {
		var r []byte
		r, err = t.a.b.do(ctx, "POST", "/tx", strings.NewReader(hex.EncodeToString(raw)), 1<<16)
		got = strings.TrimSpace(string(r))
	}
	if err == nil && got != want {
		err = &Unclear{errors.New("the " + t.a.b.k.name + " server gave an unexpected answer")}
	}
	return sent(want, err)
}
func der(n []byte) []byte {
	b := new(big.Int).SetBytes(n).Bytes()
	if b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return append([]byte{2, byte(len(b))}, b...)
}

func (b *Btc) Confirmed(ctx context.Context, id string) (bool, error) {
	if b.chair != nil {
		return b.chair.done(ctx, id)
	}
	var s struct{ Confirmed bool }
	err := b.json(ctx, "/tx/"+id+"/status", &s)
	return s.Confirmed, err
}
