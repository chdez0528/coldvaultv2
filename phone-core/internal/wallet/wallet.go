// Package wallet is the companion app's logic. Keys never reach it: it only
// ever sees addresses, balances and finished signatures.
package wallet

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"azael/core/internal/chain"
	"azael/core/internal/device"
	"azael/core/internal/genuine"
)

type Net struct {
	Name, SolName, BtcName string
	SolTx, BtcTx           string // explorer links; %s is the transaction
	Evm                    []*Evm // Ethereum first
	Sol                    *chain.Sol
	Btc                    *chain.Btc
	More                   []*Utxo // like Bitcoin
	Alts                   []*Alt
	Test                   bool
}

// Evm is a network that works like Ethereum. One address serves them all.
type Evm struct {
	*chain.Eth
	ID, Name, Tx string
}

func evm(id string, chainID int64, name, coin, url, tx string) *Evm {
	return &Evm{chain.NewEvm(url, chainID, coin), id, name, tx + "/tx/%s"}
}

func Mainnet() *Net {
	sol := chain.NewSol("https://api.mainnet-beta.solana.com")
	return &Net{Name: "mainnet", SolName: "Solana", BtcName: "Bitcoin",
		SolTx: "https://explorer.solana.com/tx/%s", BtcTx: "https://blockstream.info/tx/%s",
		Evm: []*Evm{
			evm("eth", 1, "Ethereum", "ETH", "https://ethereum-rpc.publicnode.com", "https://etherscan.io"),
			evm("base", 8453, "Base", "ETH", "https://base-rpc.publicnode.com", "https://basescan.org"),
			evm("arb", 42161, "Arbitrum One", "ETH", "https://arbitrum-one-rpc.publicnode.com", "https://arbiscan.io"),
			evm("bnb", 56, "BNB Smart Chain", "BNB", "https://bsc-rpc.publicnode.com", "https://bscscan.com"),
			evm("pol", 137, "Polygon", "POL", "https://polygon-bor-rpc.publicnode.com", "https://polygonscan.com"),
			evm("avax", 43114, "Avalanche C-Chain", "AVAX", "https://avalanche-c-chain-rpc.publicnode.com", "https://snowtrace.io"),
			evm("op", 10, "OP Mainnet", "ETH", "https://optimism-rpc.publicnode.com", "https://optimistic.etherscan.io"),
			evm("linea", 59144, "Linea", "ETH", "https://linea-rpc.publicnode.com", "https://lineascan.build"),
			evm("gno", 100, "Gnosis", "xDAI", "https://gnosis-rpc.publicnode.com", "https://gnosisscan.io"),
			evm("sonic", 146, "Sonic", "S", "https://sonic-rpc.publicnode.com", "https://sonicscan.org"),
			evm("cro", 25, "Cronos", "CRO", "https://cronos-evm-rpc.publicnode.com", "https://explorer.cronos.org"),
			evm("hype", 999, "HyperEVM", "HYPE", "https://rpc.hyperliquid.xyz/evm", "https://hyperevmscan.io"),
		},
		Sol: sol, More: moreUtxos(), Alts: mainAlts(sol),
		Btc: chain.NewBtc("https://blockstream.info/api", false)}
}

func Testnet() *Net {
	return &Net{Name: "testnet", SolName: "Solana Devnet", BtcName: "Bitcoin Testnet", Test: true,
		SolTx: "https://explorer.solana.com/tx/%s?cluster=devnet", BtcTx: "https://blockstream.info/testnet/tx/%s",
		Evm:  []*Evm{evm("eth", 11155111, "Ethereum Sepolia", "ETH", "https://ethereum-sepolia-rpc.publicnode.com", "https://sepolia.etherscan.io")},
		Sol:  chain.NewSol("https://api.devnet.solana.com"),
		Alts: testAlts(),
		Btc:  chain.NewBtc("https://blockstream.info/testnet/api", true)}
}

func (n *Net) btcCoin() (uint16, string) {
	if n.Test {
		return device.TBTC, "tBTC"
	}
	return device.BTC, "BTC"
}

func (n *Net) byID(id string) *Evm {
	if id == "" {
		return n.Evm[0]
	}
	e, _ := n.find(id)
	return e
}

// find takes an asset ID: "base" is the network's own coin, "base:0x..." a token.
func (n *Net) find(id string) (*Evm, *chain.Token) {
	net, addr, isToken := strings.Cut(id, ":")
	for _, e := range n.Evm {
		if e.ID != net {
			continue
		}
		for i := range e.Tokens {
			if e.Tokens[i].Address == addr {
				return e, &e.Tokens[i]
			}
		}
		if !isToken {
			return e, nil
		}
	}
	return nil, nil
}

// Asset is one row the person can hold, receive and send.
type Asset struct {
	ID      string `json:"id"`   // eth, sol, or a token contract
	Coin    string `json:"coin"` // eth, sol, btc or alt: how it is signed
	Name    string `json:"name"`
	Symbol  string `json:"symbol"`
	Address string `json:"address"`
	Network string `json:"network"`
	Balance string `json:"balance"` // empty until known
	Error   string `json:"error,omitempty"`
	Memo    string `json:"memo,omitempty"` // what this network calls a memo, if payments can have one
	Note    string `json:"note,omitempty"` // what to know before receiving
}

type Entry struct {
	Time    time.Time `json:"time"`
	Net     string    `json:"net"`
	Coin    string    `json:"coin"`
	Symbol  string    `json:"symbol"`
	Amount  string    `json:"amount"`
	From    string    `json:"from"`
	To      string    `json:"to"`
	Hash    string    `json:"hash"`
	Chain   string    `json:"chain,omitempty"` // which network of this kind; empty is Ethereum or Bitcoin
	Memo    string    `json:"memo,omitempty"`
	Ref     string    `json:"ref,omitempty"`    // what the network needs to find it again
	Status  string    `json:"status"`           // pending, confirmed, failed
	Unsure  bool      `json:"unsure,omitempty"` // pending, and the network never said that it has it
	Again   bool      `json:"again,omitempty"`  // the same signed payment can be sent once more; never stored
	Explore string    `json:"-"`
}

type Quote struct {
	ID      string `json:"id"`
	Asset   string `json:"asset"`
	Symbol  string `json:"symbol"`
	To      string `json:"to"`
	Amount  string `json:"amount"`
	Fee     string `json:"fee"`
	FeeSym  string `json:"feeSymbol"`
	Network string `json:"network"`

	Memo     string `json:"memo,omitempty"`
	MemoName string `json:"memoName,omitempty"`

	Dear  bool `json:"dear,omitempty"`  // the fee is far above what is usual, or above the amount
	Twice bool `json:"twice,omitempty"` // an earlier payment to this address may still be on its way

	made  time.Time
	from  string
	evm   *Evm
	eth   *chain.EthTx
	sol   *chain.SolTx
	btc   *chain.BtcTx
	utxo  *Utxo
	alt   *Alt
	draft *chain.Draft
}

type State struct {
	Connected bool           `json:"connected"`
	Problem   string         `json:"problem,omitempty"`
	Device    *device.Status `json:"device"`
	Network   string         `json:"network"`
	Test      bool           `json:"test"`
	Assets    []Asset        `json:"assets"`
	Activity  []Entry        `json:"activity"`
	Waiting   string         `json:"waiting"` // what the device is asking: "", address, sign
	Updated   time.Time      `json:"updated"`
	Pairing   *PairState     `json:"pairing,omitempty"`
	Paired    bool           `json:"paired"`   // this phone knows a device by Bluetooth
	Wireless  bool           `json:"wireless"` // connected by Bluetooth now
	Genuine   string         `json:"genuine"`  // genuine, development, uncertified, fake, unchecked, or empty
}

type Service struct {
	Main, Testing *Net
	Dial          func() (*device.Device, error)
	DialAir       func(*device.Pairing) (*device.Device, error)
	PairAir       func(dir string, ask func(string) <-chan bool) (*device.Device, *device.Pairing, error)
	dir           string

	mu      sync.Mutex
	dev     *device.Device
	st      *device.Status
	problem string
	live    bool // mainnet chosen
	assets  []Asset
	entries []Entry
	quote   *Quote
	waiting string
	updated time.Time
	refresh chan struct{}
	ethPath []uint32
	solPath []uint32
	accts   map[string]*chain.BtcAccount // by asset ID: btc, ltc...
	genuine string
	paired  *device.Pairing
	pairing *PairState
	hold    bool                // the app is not on the screen: leave the device alone
	away    bool                // and let go of it, so that another app can connect
	held    map[string]*big.Int // token balances found, by asset ID
	addrs   map[string]string   // addresses of the coins beyond the first three
	next    map[string]time.Time
	asked   map[string]time.Time // when a payment was last looked for
	force   bool                 // the person asked: look at everything now
	again   map[string]*signed   // payments whose fate is unknown, by hash
	since   time.Time            // connected to this device
}

func New(dir string) *Service {
	s := &Service{Main: Mainnet(), Testing: Testnet(), Dial: device.OpenDefault, DialAir: device.OpenPaired, PairAir: device.Pair, paired: device.LoadPairing(dir), dir: dir, live: true,
		refresh: make(chan struct{}, 1), next: map[string]time.Time{}, asked: map[string]time.Time{}, again: map[string]*signed{},
		ethPath: []uint32{44 | device.H, 60 | device.H, device.H, 0, 0},
		solPath: []uint32{44 | device.H, 501 | device.H, device.H, device.H}}
	os.MkdirAll(dir, 0o700)
	if b, err := os.ReadFile(filepath.Join(dir, "activity.json")); err == nil {
		json.Unmarshal(b, &s.entries)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "network")); err == nil {
		s.live = string(b) != "testnet"
	}
	return s
}

// net: a simulated wallet's keys sit on the PC, so it only gets test networks.
func (s *Service) net() *Net {
	if s.live && (s.st == nil || !s.st.Simulated) {
		return s.Main
	}
	return s.Testing
}

func (s *Service) State() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.net()
	r := State{Connected: s.dev != nil && s.st != nil, Problem: s.problem, Device: s.st, Network: n.Name, Test: n.Test,
		Assets: append([]Asset{}, s.assets...), Activity: []Entry{}, Waiting: s.waiting, Updated: s.updated, Genuine: s.genuine,
		Pairing: s.pairing, Paired: s.paired.Known(), Wireless: s.dev != nil && s.dev.Wireless()}
	for i := len(s.entries) - 1; i >= 0; i-- {
		if e := s.entries[i]; e.Net == n.Name && s.mine(e.From) {
			e.Again = e.Unsure && s.again[e.Hash] != nil
			r.Activity = append(r.Activity, e)
		}
	}
	return r
}

func (s *Service) mine(from string) bool {
	for _, a := range s.assets {
		if a.Address == from {
			return true
		}
	}
	for _, a := range s.accts {
		if a.Owns(from) {
			return true
		}
	}
	return false
}

// Run follows the device and the networks until ctx ends.
func (s *Service) Run(ctx context.Context) {
	go s.chainLoop(ctx)
	for ctx.Err() == nil {
		s.step(s.poll)
		select {
		case <-ctx.Done():
		case <-time.After(700 * time.Millisecond):
		}
	}
}

// step runs one round. Nonsense from a server or a device must not end the app.
func (s *Service) step(f func()) { _ = safely(func() error { f(); return nil }) }

func safely(f func() error) (err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("the server sent something this app cannot use")
		}
	}()
	return f()
}

func (s *Service) drop(problem string) {
	s.mu.Lock()
	if s.dev != nil {
		s.dev.Close()
	}
	s.dev, s.st, s.quote, s.waiting, s.problem, s.genuine = nil, nil, nil, "", problem, ""
	s.forget()
	s.mu.Unlock()
}

// Leave is for when the person leaves the app. An Azael talks to one app at a time,
// so with release it is let go, and the Windows app can connect.
func (s *Service) Leave(release bool) {
	s.mu.Lock()
	s.hold, s.away = true, release
	s.mu.Unlock()
	if release {
		s.drop("")
	}
}

// Return is for when the app is on the screen again.
func (s *Service) Return() {
	s.mu.Lock()
	s.hold, s.away = false, false
	s.mu.Unlock()
}

func (s *Service) poll() {
	s.mu.Lock()
	if s.hold {
		s.mu.Unlock()
		return
	}
	d := s.dev
	s.mu.Unlock()
	if d != nil && d.Dead() {
		s.drop("")
		d = nil
	}
	if d == nil {
		n, err := s.Dial() // only the simulator, in development
		if err != nil {
			s.mu.Lock()
			p, busy := s.paired, s.pairing != nil && s.pairing.running()
			s.mu.Unlock()
			if !p.Known() || busy {
				return
			}
			if n, err = s.DialAir(p); err != nil {
				return
			}
		}
		d = n
		s.mu.Lock()
		if s.away { // the person left while it was connecting
			s.mu.Unlock()
			d.Close()
			return
		}
		s.dev, s.since = d, time.Now()
		s.mu.Unlock()
	}
	st, ok, err := d.Status()
	if err != nil {
		s.drop(err.Error())
		return
	}
	if !ok {
		return
	}
	s.mu.Lock()
	s.st, s.problem = &st, ""
	if !st.Unlocked {
		s.quote = nil // a locked wallet shows nothing
		s.forget()
	}
	need := st.Unlocked && !st.Busy && s.assets == nil
	open := (s.genuine == "" || s.genuine == "unchecked") && !st.Simulated && !st.Updater
	s.mu.Unlock()
	if open {
		g := ""
		if !st.Busy {
			g = s.checkGenuine(d)
		}
		s.mu.Lock()
		// A fake can keep the check from ever ending, so silence does not count as good.
		if g == "" && s.genuine == "" && s.waiting == "" && time.Since(s.since) > genuineWait {
			g = "unchecked"
		}
		if g != "" {
			s.genuine = g
		}
		s.mu.Unlock()
	}
	if need {
		s.load(d)
	}
}

func (s *Service) forget() {
	s.assets, s.accts, s.held, s.addrs = nil, nil, nil, nil
	clear(s.next)
}

// always shown, even when empty, because people look for them to receive.
var always = map[string]bool{"eth:USDC": true, "eth:USDT": true, "trx:USDT": true, "sol:USDC": true, "sol:USDT": true}

func (s *Service) load(d *device.Device) {
	eth, err := d.Address(device.ETH, s.ethPath, false)
	if err != nil {
		return
	}
	sol, err := d.Address(device.SOL, s.solPath, false)
	if err != nil {
		return
	}
	s.mu.Lock()
	n := s.net()
	s.mu.Unlock()
	coin, _ := n.btcCoin()
	pub, err := d.Account(coin)
	if err != nil {
		return
	}
	acct, err := n.Btc.Account(pub)
	if err != nil {
		return
	}
	btc, _, err := acct.Receive()
	if err != nil {
		return
	}
	accts := map[string]*chain.BtcAccount{"btc": acct}
	addrs, err := loadMore(d, n, accts)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.net() != n {
		return // changed meanwhile; the next poll loads again
	}
	s.accts, s.held, s.addrs = accts, map[string]*big.Int{}, addrs
	s.assets = s.rows(n, eth, sol, btc)
	s.poke()
}

// rows lists the coins to show. Known balances are filled in by the caller.
func (s *Service) rows(n *Net, eth, sol, btc string) []Asset {
	_, sym := n.btcCoin()
	l := []Asset{{ID: "eth", Coin: "eth", Name: n.Evm[0].Name, Symbol: n.Evm[0].Coin, Address: eth, Network: n.Evm[0].Name},
		{ID: "sol", Coin: "sol", Name: n.SolName, Symbol: "SOL", Address: sol, Network: n.SolName},
		{ID: "btc", Coin: "btc", Name: n.BtcName, Symbol: sym, Address: btc, Network: n.BtcName}}
	for _, e := range n.Evm[1:] {
		l = append(l, Asset{ID: e.ID, Coin: "eth", Name: e.Name, Symbol: e.Coin, Address: eth, Network: e.Name})
	}
	for _, e := range n.Evm {
		for _, t := range e.Tokens {
			id := e.ID + ":" + t.Address
			if v := s.held[id]; v != nil || always[e.ID+":"+t.Symbol] {
				l = append(l, Asset{ID: id, Coin: "eth", Name: t.Symbol + " on " + e.Name, Symbol: t.Symbol, Address: eth, Network: e.Name})
			}
		}
	}
	for _, u := range n.More {
		if a := s.addrs[u.ID]; a != "" {
			l = append(l, Asset{ID: u.ID, Coin: "btc", Name: u.Name, Symbol: u.Symbol, Address: a, Network: u.Name})
		}
	}
	for _, a := range n.Alts {
		addr := s.addrs[a.ID]
		if a.TokensOnly {
			addr = sol
		} else if addr != "" {
			l = append(l, Asset{ID: a.ID, Coin: "alt", Name: a.Name, Symbol: a.Symbol, Address: addr, Network: a.Net, Memo: a.Memo, Note: a.Note})
		}
		h, ok := a.Client.(chain.Holder)
		if !ok || addr == "" {
			continue
		}
		for _, t := range h.Tokens() {
			id := a.ID + ":" + t.Address
			if s.held[id] != nil || always[a.ID+":"+t.Symbol] {
				l = append(l, Asset{ID: id, Coin: "alt", Name: t.Symbol + " on " + a.Net, Symbol: t.Symbol, Address: addr, Network: a.Net})
			}
		}
	}
	return l
}

// genuineWait is how long a device may take to prove itself before the app says so.
var genuineWait = 15 * time.Second

// checkGenuine never blocks the wallet; the window shows what it means.
func (s *Service) checkGenuine(d *device.Device) string {
	n := make([]byte, 32)
	rand.Read(n)
	r, err := d.Identity(n)
	var no *device.Refused
	if errors.As(err, &no) && no.Code == -5 {
		return "" // busy: ask again
	}
	if err != nil && !errors.As(err, &no) {
		return ""
	}
	if err != nil {
		return "fake" // every Azael answers this
	}
	var lost error
	st, err := genuine.Check(genuine.Maker(), genuine.MakerSLH(), r, n, func() ([]byte, error) {
		c, err := d.Certificate()
		if err != nil && (!errors.As(err, &no) || no.Code == -5) {
			lost = err
		}
		return c, err
	})
	if lost != nil {
		return "" // interrupted: ask again
	}
	if err != nil {
		return "fake"
	}
	return st
}

func (s *Service) poke() {
	select {
	case s.refresh <- struct{}{}:
	default:
	}
}
func (s *Service) Refresh() {
	s.mu.Lock()
	s.force = true
	s.mu.Unlock()
	s.poke()
}

func (s *Service) chainLoop(ctx context.Context) {
	for {
		wait := 20 * time.Second
		s.mu.Lock()
		for _, e := range s.entries {
			if e.Status == "pending" && time.Since(e.Time) < 30*time.Minute {
				wait = 5 * time.Second
			}
		}
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-s.refresh:
		case <-time.After(wait):
		}
		s.step(func() { s.balances(ctx) })
		s.step(func() { s.track(ctx) })
	}
}

func (s *Service) balances(ctx context.Context) {
	s.mu.Lock()
	n, list, acct := s.net(), append([]Asset{}, s.assets...), s.accts["btc"]
	accts, addrs, force := s.accts, map[string]string{}, s.force
	s.force = false
	for k, v := range s.addrs {
		addrs[k] = v
	}
	held := map[string]*big.Int{}
	for k, v := range s.held {
		held[k] = v
	}
	s.mu.Unlock()
	if len(list) == 0 || acct == nil {
		return
	}
	all := ctx
	ctx, stop := context.WithTimeout(all, 40*time.Second) // a server that never ends its answer
	defer stop()
	long, stop := context.WithTimeout(all, 2*time.Minute) // for the coins with many addresses
	defer stop()
	var mu sync.Mutex
	var wg sync.WaitGroup
	bal, bad := map[string]string{}, map[string]string{}
	run := func(id string, dec int, f func() (*big.Int, error)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var v *big.Int
			err := safely(func() (err error) { v, err = f(); return })
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				bad[id] = err.Error()
			} else {
				bal[id] = chain.FormatUnits(v, dec)
			}
		}()
	}
	eth, sol, btc := list[0].Address, list[1].Address, list[2].Address
	run("sol", 9, func() (*big.Int, error) { return n.Sol.Balance(ctx, sol) })
	run("btc", 8, func() (*big.Int, error) {
		v, err := acct.Refresh(long)
		if err == nil {
			btc, _, err = acct.Receive()
		}
		return v, err
	})
	now := time.Now()
	for _, u := range n.More {
		a := accts[u.ID]
		if a == nil || !s.dueNow(u.ID, u.Every, now, force) {
			continue
		}
		run(u.ID, 8, func() (*big.Int, error) {
			v, err := a.Refresh(long)
			if err == nil {
				next, _, _ := a.Receive()
				mu.Lock()
				addrs[u.ID] = next
				mu.Unlock()
			}
			return v, err
		})
	}
	tokens := func(id string, list []chain.Token, found map[string]*big.Int, err error) { // with mu held
		for _, t := range list {
			key := id + ":" + t.Address
			if err != nil {
				if held[key] != nil || always[id+":"+t.Symbol] {
					bad[key] = err.Error()
				}
				continue
			}
			delete(held, key)
			v := new(big.Int)
			if found[t.Address] != nil {
				v = found[t.Address]
				held[key] = v
			}
			bal[key] = chain.FormatUnits(v, t.Decimals)
		}
	}
	for _, a := range n.Alts {
		addr := s.addrOf(a, sol, addrs)
		if addr == "" || !s.dueNow(a.ID, a.Every, now, force) {
			continue
		}
		if !a.TokensOnly {
			run(a.ID, a.Dec, func() (*big.Int, error) { return a.Balance(ctx, addr) })
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			var found map[string]*big.Int
			var list []chain.Token
			err := safely(func() (err error) { found, list, err = holdings(ctx, a, addr); return })
			mu.Lock()
			defer mu.Unlock()
			tokens(a.ID, list, found, err)
		}()
	}
	for _, e := range n.Evm {
		run(e.ID, 18, func() (*big.Int, error) { return e.Balance(ctx, eth) })
		wg.Add(1)
		go func() {
			defer wg.Done()
			var found map[string]*big.Int
			err := safely(func() (err error) { found, err = e.TokenBalances(ctx, eth); return })
			mu.Lock()
			defer mu.Unlock()
			tokens(e.ID, e.Tokens, found, err)
		}()
	}
	wg.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.net() != n || s.accts["btc"] != acct || len(s.assets) == 0 || s.assets[0].Address != eth {
		return // the device or network changed while we were asking
	}
	old := map[string]Asset{}
	for _, a := range s.assets {
		old[a.ID] = a
	}
	s.held, s.addrs = held, addrs
	s.assets = s.rows(n, eth, sol, btc)
	for i := range s.assets {
		a := &s.assets[i]
		was := old[a.ID]
		if a.Error = bad[a.ID]; a.Error != "" {
			a.Balance = was.Balance
		} else if v, ok := bal[a.ID]; ok {
			a.Balance = v
		} else { // not asked this time
			a.Balance, a.Error = was.Balance, was.Error
		}
	}
	s.updated = time.Now()
}

func (s *Service) track(ctx context.Context) {
	ctx, stop := context.WithTimeout(ctx, time.Minute)
	defer stop()
	s.mu.Lock()
	n, list := s.net(), append([]Entry{}, s.entries...)
	s.mu.Unlock()
	for _, e := range list {
		if e.Status != "pending" || e.Net != n.Name {
			continue
		}
		var done, ok bool
		var err error
		switch e.Coin {
		case "sol":
			done, ok, err = n.Sol.Confirmed(ctx, e.Hash)
			if err == nil && !done && time.Since(e.Time) > 3*time.Minute {
				done, ok = true, false // its blockhash has expired: it can no longer land
			}
		case "btc":
			if u := n.utxo(e.Chain); u != nil && s.look(e, u.Every) {
				done, err = u.Confirmed(ctx, e.Hash)
				ok = done
			}
		case "alt":
			if a := n.byAlt(e.Chain); a != nil && s.look(e, a.Every) {
				done, ok, err = a.Confirmed(ctx, e.Hash, e.Ref)
				if err == nil && !done && a.Dies > 0 && time.Since(e.Time) > a.Dies {
					done, ok = true, false // it carried a time limit, which has passed
				}
			}
		default:
			if net := n.byID(e.Chain); net != nil {
				done, ok, err = net.Confirmed(ctx, e.Hash)
			}
		}
		if err != nil || !done {
			continue
		}
		s.mu.Lock()
		for i := range s.entries {
			if s.entries[i].Hash == e.Hash {
				s.entries[i].Status, s.entries[i].Unsure = map[bool]string{true: "confirmed", false: "failed"}[ok], false
				delete(s.again, e.Hash)
				delete(s.next, e.Chain) // see the new balance soon
			}
		}
		s.save()
		s.mu.Unlock()
		s.poke()
	}
}

func (s *Service) save() {
	b, _ := json.MarshalIndent(s.entries, "", " ")
	f := filepath.Join(s.dir, "activity.json")
	if os.WriteFile(f+".tmp", b, 0o600) == nil {
		os.Rename(f+".tmp", f)
	}
}

func (s *Service) SetNetwork(name string) error {
	if name != "mainnet" && name != "testnet" {
		return errors.New("unknown network")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if name == "mainnet" && s.st != nil && s.st.Simulated {
		return errors.New("the simulator only works on test networks. Real funds need the real device")
	}
	s.live = name == "mainnet"
	s.quote = nil
	s.forget()
	os.WriteFile(filepath.Join(s.dir, "network"), []byte(name), 0o600)
	return nil
}

func (s *Service) asset(id string) (*Net, Asset, *device.Device, error) {
	for _, a := range s.assets {
		if a.ID == id && s.dev != nil {
			return s.net(), a, s.dev, nil
		}
	}
	return nil, Asset{}, nil, errors.New("unlock your Azael first")
}

func (s *Service) Prepare(ctx context.Context, id, to, memo, amount string) (*Quote, error) {
	s.mu.Lock()
	n, a, _, err := s.asset(id)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	var rnd [12]byte
	rand.Read(rnd[:])
	q := &Quote{ID: hex.EncodeToString(rnd[:]), Asset: id, Symbol: a.Symbol, from: a.Address, made: time.Now()}
	if memo != "" && a.Memo == "" {
		return nil, errors.New("payments on this network cannot carry a memo")
	}
	if a.Coin == "alt" {
		net, t := n.alt(id)
		if net == nil {
			return nil, errors.New("this coin is not on the selected network")
		}
		d, err := net.Prepare(ctx, a.Address, to, memo, amount, t)
		if err != nil {
			return nil, err
		}
		q.take(net, d)
	} else if a.Coin == "btc" {
		acct := s.acct(id)
		if q.utxo = n.utxo(id); q.utxo == nil || acct == nil {
			return nil, errors.New("this coin is not on the selected network")
		}
		if q.btc, err = acct.Prepare(ctx, to, amount); err != nil {
			return nil, err
		}
		q.To, q.Network, q.FeeSym = to, a.Network, a.Symbol
		q.Fee = chain.FormatUnits(new(big.Int).SetUint64(q.btc.Fee), 8)
		q.Amount = chain.FormatUnits(new(big.Int).SetUint64(q.btc.Amount), 8)
	} else if a.Coin == "sol" {
		if q.sol, err = n.Sol.Prepare(ctx, a.Address, to, amount); err != nil {
			return nil, err
		}
		q.To, q.Network, q.FeeSym, q.Fee = chain.Base58(q.sol.To[:]), n.SolName, "SOL", "0.000005"
		q.Amount = chain.FormatUnits(new(big.Int).SetUint64(q.sol.Lamports), 9)
	} else {
		net, t := n.find(id)
		if net == nil {
			return nil, errors.New("this coin is not on the selected network")
		}
		dec := 18
		q.evm = net
		if t != nil {
			dec = t.Decimals
		}
		var sent *big.Int
		if q.To, _, err = chain.EthAddress(to); err != nil {
			return nil, err
		}
		if q.To == a.Address {
			return nil, errors.New("this is your own address")
		}
		if q.eth, sent, err = net.Prepare(ctx, a.Address, q.To, amount, t); err != nil {
			return nil, err
		}
		q.Network, q.FeeSym, q.Fee, q.Amount = net.Name, net.Coin, chain.FormatUnits(q.eth.MaxFee(), 18), chain.FormatUnits(sent, dec)
		q.Dear = net.Dear(q.eth, t != nil)
	}
	s.mu.Lock()
	for _, e := range s.entries {
		if e.Status == "pending" && e.Net == n.Name && e.Symbol == q.Symbol && e.To == q.To && (e.Unsure || e.Amount == q.Amount) && time.Since(e.Time) < 24*time.Hour {
			q.Twice = true
		}
	}
	s.quote = q
	s.mu.Unlock()
	return q, nil
}

func (s *Service) acct(id string) *chain.BtcAccount {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.accts[id]
}

func (s *Service) wait(what string) {
	s.mu.Lock()
	s.waiting = what
	s.mu.Unlock()
}

// Send signs exactly the quote the person reviewed, then broadcasts it.
func (s *Service) Send(ctx context.Context, id string) (*Entry, error) {
	s.mu.Lock()
	q := s.quote
	if q == nil || q.ID != id || time.Since(q.made) > 5*time.Minute {
		s.mu.Unlock()
		return nil, errors.New("this payment is out of date. Review it again")
	}
	s.quote = nil
	n, a, d, err := s.asset(q.Asset)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if a.Address != q.from && q.btc == nil {
		return nil, errors.New("a different wallet is connected now. Review the payment again")
	}
	s.wait("sign")
	p, err := s.sign(ctx, n, d, q)
	s.wait("")
	if err != nil {
		return nil, err
	}
	p.entry = Entry{Time: time.Now(), Net: n.Name, Coin: a.Coin, Symbol: q.Symbol, Amount: q.Amount, From: a.Address, To: q.To, Hash: p.id, Status: "pending", Chain: p.chain, Memo: q.Memo, Ref: p.ref}
	return s.handOver(ctx, p)
}

func friendly(d *device.Device, err error) error {
	var r *device.Refused
	if errors.As(err, &r) && r.Code == -4 {
		return errors.New("you rejected this on the device. Nothing was sent")
	}
	if errors.As(err, &r) && r.Code == -2 {
		return errors.New("no answer on the device in time. Nothing was sent")
	}
	if errors.Is(err, device.ErrTimeout) {
		d.Cancel()
	}
	return err
}

// Verify shows an address on the device and waits for the person to compare it.
func (s *Service) Verify(id string) error {
	s.mu.Lock()
	n, a, d, err := s.asset(id)
	acct := s.accts[id]
	s.mu.Unlock()
	if err != nil {
		return err
	}
	coin, p := uint16(device.ETH), s.ethPath
	if a.Coin == "sol" {
		coin, p = device.SOL, s.solPath
	}
	if a.Coin == "alt" {
		net, _ := n.alt(id)
		if net == nil {
			return errors.New("this coin is not on the selected network")
		}
		if coin, p = net.Coin, net.Path; net.TokensOnly {
			coin = device.SOL // tokens arrive at the wallet's own address
		}
	}
	if a.Coin == "btc" {
		u := n.utxo(id)
		if u == nil || acct == nil {
			return errors.New("this coin is not on the selected network")
		}
		addr, i, err := acct.Receive()
		if err != nil {
			return err
		}
		a.Address = addr
		coin, p = u.Coin, append(slices.Clone(u.Path), 0, i)
	}
	s.wait("address")
	defer s.wait("")
	got, err := d.Address(coin, p, true)
	if err != nil {
		return err
	}
	if got != a.Address {
		return errors.New("the device shows a different address. Do not use the one on this screen")
	}
	return nil
}

func (s *Service) Cancel() {
	s.mu.Lock()
	d := s.dev
	s.mu.Unlock()
	if d != nil {
		d.Cancel()
	}
}

func (s *Service) Lock() error {
	s.mu.Lock()
	d := s.dev
	s.mu.Unlock()
	if d == nil {
		return errors.New("no device is connected")
	}
	if err := d.Lock(); err != nil {
		return err
	}
	s.poll()
	return nil
}

func (s *Service) TestSol(ctx context.Context) error {
	s.mu.Lock()
	n, a, _, err := s.asset("sol")
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if !n.Test {
		return errors.New("test SOL only exists on the test network")
	}
	if err := n.Sol.Airdrop(ctx, a.Address); err != nil {
		return err
	}
	time.AfterFunc(3*time.Second, s.poke)
	return nil
}

// Link returns the explorer page for one of our own transactions.
func (s *Service) Link(hash string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.entries {
		if e.Hash == hash {
			n := s.Main
			if e.Net == "testnet" {
				n = s.Testing
			}
			switch e.Coin {
			case "sol":
				return n.SolTx, true
			case "btc":
				if u := n.utxo(e.Chain); u != nil {
					return u.Tx, true
				}
				return "", false
			case "alt":
				if a := n.byAlt(e.Chain); a != nil {
					return a.Tx, true
				}
				return "", false
			}
			if net := n.byID(e.Chain); net != nil {
				return net.Tx, true
			}
		}
	}
	return "", false
}
