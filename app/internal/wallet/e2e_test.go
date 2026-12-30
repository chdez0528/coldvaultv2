package wallet

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"coldvault/app/internal/chain"
	"coldvault/app/internal/device"
	"coldvault/app/internal/simdev"
)

/* ---- a person: reads the device's pixels and presses its buttons ---- */

type person struct {
	t    *testing.T
	port *simdev.Port
	font [91][5]byte
}

func newPerson(t *testing.T, dir, addr string) *person {
	p := &person{t: t, port: simdev.NewPort(dir)}
	src, err := os.ReadFile("../../../core/app/cv_gfx.c")
	if err != nil {
		t.Fatal(err)
	}
	table := string(src)[strings.Index(string(src), "F[91][5]"):]
	for i, m := range regexp.MustCompile(`\{([^{};]+,[^{};]+)\}`).FindAllStringSubmatch(table, 91) {
		for j, v := range strings.Split(m[1], ",") {
			fmt.Sscan(strings.TrimSpace(v), &p.font[i][j])
		}
	}
	if err := p.port.Plug(addr); err != nil {
		t.Fatal(err)
	}
	return p
}

// text decodes centered text drawn at row y, scale k.
func (p *person) text(y, k int) string {
	f, _, err := p.port.Device().Frame()
	if err != nil {
		p.t.Fatal(err)
	}
	px := func(x, y int) uint16 { return binary.LittleEndian.Uint16(f[(y*240+x)*2:]) }
	for n := 40 / k; n > 0; n-- {
		x0, s := (240-n*6*k+k)/2, ""
		if x0 < 0 {
			continue
		}
		bg := px(x0-1, y)
		for c := 0; c < n; c++ {
			var g [5]byte
			for i := range g {
				for r := 0; r < 7; r++ {
					if px(x0+c*6*k+i*k, y+r*k) != bg {
						g[i] |= 1 << r
					}
				}
			}
			for ch, v := range p.font {
				if v == g {
					s += string(rune(ch + 32))
					break
				}
			}
		}
		if len(s) == n && strings.TrimSpace(s) == s {
			return s
		}
	}
	return ""
}
func (p *person) title() string { time.Sleep(50 * time.Millisecond); return p.text(12, 2) }
func (p *person) press(k int) {
	d := p.port.Device()
	d.Key(k, true)
	d.Key(k, false)
}
func (p *person) hold(k int, ms int) {
	d := p.port.Device()
	d.Key(k, true)
	time.Sleep(time.Duration(ms) * time.Millisecond)
	d.Key(k, false)
}
func (p *person) want(title string) {
	p.t.Helper()
	got := ""
	for i := 0; i < 200; i++ {
		if got = p.title(); got == title {
			return
		}
	}
	p.t.Fatalf("screen shows %q, want %q", got, title)
}

const left, right, ok = 0, 1, 2

func (p *person) pin(s string) {
	for _, c := range s {
		for i := 0; p.text(108, 7) != string(c); i++ {
			if i > 10 {
				p.t.Fatalf("digit %c never came up", c)
			}
			p.press(right)
		}
		p.press(ok)
	}
	p.hold(ok, 1600)
}
func (p *person) create(pin string) []string {
	p.want("ColdVault")
	p.press(ok)
	p.want("Your 24 words")
	p.press(ok)
	var words []string
	for i := 0; i < 24; i++ {
		p.want("Write this down")
		words = append(words, p.text(112, 4))
		p.press(right)
	}
	for r := 0; r < 3; r++ {
		var n int
		if _, err := fmt.Sscanf(p.title(), "Word %d?", &n); err != nil {
			p.t.Fatal("no word question: ", p.title())
		}
		for i := 0; i < 4; i++ {
			if p.text(62+40*i, 2) == words[n-1] {
				break
			}
			p.press(right)
			if i == 3 {
				p.t.Fatalf("word %d (%s) not offered", n, words[n-1])
			}
		}
		p.press(ok)
	}
	p.want("Choose a PIN")
	p.pin(pin)
	p.want("Repeat PIN")
	p.pin(pin)
	p.want("Wallet created")
	p.press(ok)
	p.want("ColdVault")
	return words
}
func (p *person) restore(words []string, pin string) {
	p.press(right)
	p.press(ok)
	p.want("How many?")
	if len(words) == 24 {
		p.press(right)
	}
	p.press(ok)
	for i, w := range words {
		p.want(fmt.Sprintf("Word %d of %d", i+1, len(words)))
		for typed := 0; ; {
			whole := false
			found := false
			for j := 0; j < 30 && !found; j++ {
				if p.text(126, 3) == w {
					found, whole = true, true
				} else if typed < len(w) && p.text(122, 4) == w[typed:typed+1] {
					found = true
				} else {
					p.press(right)
				}
			}
			if !found {
				p.t.Fatalf("cannot type %s", w)
			}
			p.press(ok)
			if whole {
				break
			}
			typed++
		}
	}
	p.want("Choose a PIN")
	p.pin(pin)
	p.want("Repeat PIN")
	p.pin(pin)
	p.want("Wallet restored")
	p.press(ok)
}

/* ---- a tiny blockchain that checks what it is sent ---- */

type node struct {
	mu      sync.Mutex
	sent    []string
	chainID string
}

func (n *node) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Method string
		Params []any
	}
	json.NewDecoder(r.Body).Decode(&q)
	n.mu.Lock()
	defer n.mu.Unlock()
	res := map[string]any{
		"eth_chainId": n.chainID, "eth_getBalance": "0xde0b6b3a7640000", "eth_getTransactionCount": "0x7",
		"eth_getBlockByNumber": map[string]string{"baseFeePerGas": "0x3b9aca00"}, "eth_maxPriorityFeePerGas": "0x5f5e100",
		"eth_estimateGas": "0x5208", "eth_call": "0x" + strings.Repeat("0", 58) + "4c4b40",
		"eth_getTransactionReceipt": map[string]string{"status": "0x1"},
		"getBalance":                map[string]any{"value": 2000000000},
		"getLatestBlockhash":        map[string]any{"value": map[string]string{"blockhash": "4uQeVj5tqViQh7yWWGStvkEG1Zmhx6uasJtWCJziofM"}},
		"getSignatureStatuses":      map[string]any{"value": []any{map[string]any{"err": nil, "confirmationStatus": "confirmed"}}},
	}[q.Method]
	if q.Method == "eth_sendRawTransaction" || q.Method == "sendTransaction" {
		n.sent = append(n.sent, q.Params[0].(string))
		res = fmt.Sprintf("0xhash%d", len(n.sent))
	}
	json.NewEncoder(w).Encode(map[string]any{"result": res})
}

// recover returns the address that signed an EIP-1559 transaction we built.
func recoverSender(t *testing.T, raw string, tx *chain.EthTx) string {
	b, _ := hex.DecodeString(raw[2:])
	tail := func(end int) ([]byte, int) { // last RLP string ending at end
		for _, l := range []int{32, 31, 30} {
			if b[end-l-1] == byte(0x80+l) {
				return b[end-l : end], end - l - 1
			}
		}
		t.Fatal("cannot read signature")
		return nil, 0
	}
	sb, at := tail(len(b))
	rb, at := tail(at)
	y := uint(0)
	if b[at-1] == 1 {
		y = 1
	}
	P, _ := new(big.Int).SetString("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f", 16)
	N, _ := new(big.Int).SetString("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)
	G := [2]*big.Int{new(big.Int), new(big.Int)}
	G[0].SetString("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", 16)
	G[1].SetString("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8", 16)
	m := func(a, b *big.Int) *big.Int { c := new(big.Int).Mul(a, b); return c.Mod(c, P) }
	add := func(a, b [2]*big.Int) [2]*big.Int {
		if a[0] == nil {
			return b
		}
		if b[0] == nil {
			return a
		}
		var l *big.Int
		if a[0].Cmp(b[0]) == 0 {
			if a[1].Cmp(b[1]) != 0 {
				return [2]*big.Int{}
			}
			l = m(m(big.NewInt(3), m(a[0], a[0])), new(big.Int).ModInverse(new(big.Int).Lsh(a[1], 1), P))
		} else {
			l = m(new(big.Int).Sub(b[1], a[1]), new(big.Int).ModInverse(new(big.Int).Mod(new(big.Int).Sub(b[0], a[0]), P), P))
		}
		x := new(big.Int).Sub(m(l, l), new(big.Int).Add(a[0], b[0]))
		x.Mod(x, P)
		yy := new(big.Int).Sub(m(l, new(big.Int).Sub(a[0], x)), a[1])
		return [2]*big.Int{x, yy.Mod(yy, P)}
	}
	mul := func(p [2]*big.Int, k *big.Int) (r [2]*big.Int) {
		for i := k.BitLen() - 1; i >= 0; i-- {
			r = add(r, r)
			if k.Bit(i) == 1 {
				r = add(r, p)
			}
		}
		return
	}
	R, S := new(big.Int).SetBytes(rb), new(big.Int).SetBytes(sb)
	h := chain.Keccak256(tx.Unsigned())
	ry := new(big.Int).ModSqrt(new(big.Int).Add(m(R, m(R, R)), big.NewInt(7)), P)
	if ry.Bit(0) != y {
		ry.Sub(P, ry)
	}
	ri := new(big.Int).ModInverse(R, N)
	u1 := new(big.Int).Mul(new(big.Int).Neg(new(big.Int).SetBytes(h[:])), ri)
	u2 := new(big.Int).Mul(S, ri)
	q := add(mul(G, u1.Mod(u1, N)), mul([2]*big.Int{R, ry}, u2.Mod(u2, N)))
	var pub [64]byte
	q[0].FillBytes(pub[:32])
	q[1].FillBytes(pub[32:])
	k := chain.Keccak256(pub[:])
	a, _, _ := chain.EthAddress("0x" + hex.EncodeToString(k[12:]))
	return a
}

func until(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 1400; i++ { // the longest lockout is 64 s
		if f() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("timed out waiting for ", what)
}

func service(t *testing.T, addr string, n *node) *Service {
	srv := httptest.NewServer(n)
	t.Cleanup(srv.Close)
	s := New(t.TempDir())
	s.Testing.Eth.URL, s.Testing.Sol.URL = srv.URL, srv.URL
	s.Main.Eth.URL, s.Main.Sol.URL = "http://127.0.0.1:1", "http://127.0.0.1:1"
	s.Dial = func() (*device.Device, error) { return device.Open(addr) }
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	go s.Run(ctx)
	return s
}

func TestWholeWallet(t *testing.T) {
	const addr = "127.0.0.1:47991"
	dir := t.TempDir()
	p := newPerson(t, dir, addr)
	n := &node{chainID: "0xaa36a7"}
	s := service(t, addr, n)
	until(t, "device", func() bool { return s.State().Connected })
	if st := s.State(); st.Device.Initialized || len(st.Assets) != 0 || !st.Test {
		t.Fatalf("fresh device: %+v", st)
	}
	words := p.create("1234")
	until(t, "balances", func() bool { st := s.State(); return len(st.Assets) == 3 && st.Assets[2].Balance != "" })
	st := s.State()
	if st.Assets[0].Balance != "1" || st.Assets[1].Balance != "2" || st.Assets[2].Balance != "5" {
		t.Fatalf("balances %+v", st.Assets)
	}
	if err := s.SetNetwork("mainnet"); err == nil {
		t.Fatal("a simulated wallet must never reach mainnet")
	}
	me, sol := st.Assets[0].Address, st.Assets[1].Address
	ctx := context.Background()
	const to = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"

	// ETH: device shows the same facts, signature belongs to this wallet
	q, err := s.Prepare(ctx, "eth", to, "0.25")
	if err != nil {
		t.Fatal(err)
	}
	tx := q.eth
	res := make(chan error, 1)
	go func() { _, err := s.Send(ctx, q.ID); res <- err }()
	p.want("Review")
	if got := p.text(224, 1); got != "1 of 4" {
		t.Fatal(got)
	}
	p.hold(ok, 1700) // holding OK early must not sign
	p.want("Review")
	p.press(right)
	p.press(right)
	p.press(right)
	p.want("Sign?")
	p.hold(ok, 1700)
	if err := <-res; err != nil {
		t.Fatal(err)
	}
	if got := recoverSender(t, n.sent[0], tx); got != me {
		t.Fatalf("signed by %s, wallet is %s", got, me)
	}
	if _, err := s.Send(ctx, q.ID); err == nil {
		t.Fatal("a payment must not be sent twice")
	}
	p.want("Signed")
	p.press(ok)
	until(t, "confirmation", func() bool { a := s.State().Activity; return len(a) == 1 && a[0].Status == "confirmed" })

	// Token
	if q, err = s.Prepare(ctx, st.Assets[2].ID, to, "max"); err != nil || q.Amount != "5" {
		t.Fatal(q, err)
	}
	tx = q.eth
	go func() { _, err := s.Send(ctx, q.ID); res <- err }()
	p.want("Review")
	for i := 0; i < 4; i++ {
		p.press(right)
	}
	p.want("Sign?")
	p.hold(ok, 1700)
	if err := <-res; err != nil {
		t.Fatal(err)
	}
	if got := recoverSender(t, n.sent[1], tx); got != me {
		t.Fatal("token signer ", got)
	}
	p.press(ok)

	// Reject
	if q, err = s.Prepare(ctx, "sol", "11111111111111111111111111111112", "0.5"); err != nil {
		t.Fatal(err)
	}
	go func() { _, err := s.Send(ctx, q.ID); res <- err }()
	p.want("Review")
	p.hold(left, 1000)
	if err := <-res; err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatal(err)
	}
	if len(n.sent) != 2 {
		t.Fatal("something was sent after a rejection")
	}
	p.press(ok)

	// SOL (Broadcast verifies the signature against our own key)
	q, _ = s.Prepare(ctx, "sol", "11111111111111111111111111111112", "max")
	go func() { _, err := s.Send(ctx, q.ID); res <- err }()
	p.want("Review")
	for i := 0; i < 3; i++ {
		p.press(right)
	}
	p.hold(ok, 1700)
	if err := <-res; err != nil {
		t.Fatal(err)
	}
	b, _ := base64.StdEncoding.DecodeString(n.sent[2])
	if chain.Base58(b[69:101]) != sol || binary.LittleEndian.Uint64(b[len(b)-8:]) != 1999995000 {
		t.Fatal("wrong SOL transaction")
	}
	p.press(ok)

	// Address check
	go func() { res <- s.Verify("eth") }()
	p.want("Your address")
	p.press(ok)
	if err := <-res; err != nil {
		t.Fatal(err)
	}

	// Refused before the device is even asked
	for _, bad := range [][2]string{{"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD", "0.1"}, {to, "2"}, {to, "-1"}, {to, "1e3"}, {me, "0.1"}, {to, "max2"}} {
		if _, err := s.Prepare(ctx, "eth", bad[0], bad[1]); err == nil {
			t.Fatal("accepted ", bad)
		}
	}
	n.mu.Lock()
	n.chainID = "0x1"
	n.mu.Unlock()
	if _, err := s.Prepare(ctx, "eth", to, "0.1"); err == nil {
		t.Fatal("accepted a node on the wrong chain")
	}

	// Lock hides everything; a wrong PIN stays locked; a power cycle keeps the wallet
	if err := s.Lock(); err != nil {
		t.Fatal(err)
	}
	p.want("Enter PIN")
	until(t, "lock", func() bool { return len(s.State().Assets) == 0 })
	p.pin("9999")
	p.want("Enter PIN")
	time.Sleep(1500 * time.Millisecond)
	p.port.Unplug()
	until(t, "unplug", func() bool { return !s.State().Connected })
	if err := p.port.Plug(addr); err != nil {
		t.Fatal(err)
	}
	p.want("Enter PIN")
	time.Sleep(1200 * time.Millisecond)
	p.pin("1234")
	p.want("ColdVault")
	until(t, "unlock", func() bool { a := s.State().Assets; return len(a) == 3 && a[0].Address == me && a[1].Address == sol })
	p.port.Unplug()

	// The written words bring the same wallet back on another device
	p2 := newPerson(t, t.TempDir(), addr)
	p2.restore(words, "4321")
	until(t, "restored wallet", func() bool { a := s.State().Assets; return len(a) == 3 && a[0].Address == me && a[1].Address == sol })
	p2.port.Unplug()
}

func TestEightWrongPINsErase(t *testing.T) {
	if testing.Short() {
		t.Skip("waits out the lockout delays")
	}
	const addr = "127.0.0.1:47992"
	p := newPerson(t, t.TempDir(), addr)
	defer p.port.Unplug()
	p.restore(strings.Fields(strings.Repeat("abandon ", 11)+"about"), "1234")
	s := service(t, addr, &node{chainID: "0xaa36a7"})
	until(t, "address", func() bool {
		a := s.State().Assets
		return len(a) > 0 && a[0].Address == "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
	})
	s.Lock()
	for i := 0; i < 8; i++ {
		p.want("Enter PIN")
		until(t, "lockout to pass", func() bool { return p.text(108, 7) != "" })
		p.pin("0000")
		time.Sleep(2500 * time.Millisecond)
	}
	p.want("Device erased")
	p.hold(ok, 1700)
	p.want("ColdVault")
	until(t, "uninitialized", func() bool { st := s.State(); return st.Device != nil && !st.Device.Initialized })
}
