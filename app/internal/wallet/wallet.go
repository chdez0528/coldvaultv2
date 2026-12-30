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
	"strings"
	"sync"
	"time"

	"coldvault/app/internal/chain"
	"coldvault/app/internal/device"
	"coldvault/app/internal/genuine"
)

type Net struct {
	Name, SolName, BtcName string
	SolTx, BtcTx           string // explorer links; %s is the transaction
	Evm                    []*Evm // Ethereum first
	Sol                    *chain.Sol
	Btc                    *chain.Btc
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
	return &Net{Name: "mainnet", SolName: "Solana", BtcName: "Bitcoin",
		SolTx: "https://explorer.solana.com/tx/%s", BtcTx: "https://blockstream.info/tx/%s",
		Evm: []*Evm{
			evm("eth", 1, "Ethereum", "ETH", "https://ethereum-rpc.publicnode.com", "https://etherscan.io"),
			evm("base", 8453, "Base", "ETH", "https://base-rpc.publicnode.com", "https://basescan.org"),
			evm("arb", 42161, "Arbitrum One", "ETH", "https://arbitrum-one-rpc.publicnode.com", "https://arbiscan.io"),
			evm("bnb", 56, "BNB Smart Chain", "BNB", "https://bsc-rpc.publicnode.com", "https://bscscan.com"),
			evm("pol", 137, "Polygon", "POL", "https://polygon-bor-rpc.publicnode.com", "https://polygonscan.com"),
			evm("avax", 43114, "Avalanche C-Chain", "AVAX", "https://avalanche-c-chain-rpc.publicnode.com", "https://snowtrace.io"),
		},
		Sol: chain.NewSol("https://api.mainnet-beta.solana.com"),
		Btc: chain.NewBtc("https://blockstream.info/api", false)}
}

func Testnet() *Net {
	return &Net{Name: "testnet", SolName: "Solana Devnet", BtcName: "Bitcoin Testnet", Test: true,
		SolTx: "https://explorer.solana.com/tx/%s?cluster=devnet", BtcTx: "https://blockstream.info/testnet/tx/%s",
		Evm: []*Evm{evm("eth", 11155111, "Ethereum Sepolia", "ETH", "https://ethereum-sepolia-rpc.publicnode.com", "https://sepolia.etherscan.io")},
		Sol: chain.NewSol("https://api.devnet.solana.com"),
		Btc: chain.NewBtc("https://blockstream.info/testnet/api", true)}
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
	Coin    string `json:"coin"` // eth, sol or btc: how it is signed
	Name    string `json:"name"`
	Symbol  string `json:"symbol"`
	Address string `json:"address"`
	Network string `json:"network"`
	Balance string `json:"balance"` // empty until known
	Error   string `json:"error,omitempty"`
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
	Chain   string    `json:"chain,omitempty"` // which Ethereum-like network; empty is Ethereum
	Status  string    `json:"status"`          // pending, confirmed, failed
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
	made    time.Time
	from    string
	evm     *Evm
	eth     *chain.EthTx
	sol     *chain.SolTx
	btc     *chain.BtcTx
}

// Progress of a firmware update: ask, confirm, sending, installing, done or failed.
type Progress struct {
	Stage   string `json:"stage"`
	Version string `json:"version"`
	Percent int    `json:"percent"`
	Error   string `json:"error,omitempty"`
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
	Update    *Progress      `json:"update,omitempty"`
	Pairing   *PairState     `json:"pairing,omitempty"`
	Paired    bool           `json:"paired"`   // this computer knows a device by Bluetooth
	Wireless  bool           `json:"wireless"` // connected by Bluetooth now
	Genuine   string         `json:"genuine"`  // genuine, development, uncertified, fake, or empty
}

type Service struct {
	Main, Testing *Net
	Dial          func() (*device.Device, error)
	DialAir       func(*device.Pairing) (*device.Device, error)
	PairAir       func(dir string, show func(string)) (*device.Device, *device.Pairing, error)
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
	update  *Progress
	updated time.Time
	refresh chan struct{}
	ethPath []uint32
	solPath []uint32
	btc     *chain.BtcAccount
	genuine string
	paired  *device.Pairing
	pairing *PairState
	held    map[string]*big.Int // token balances found, by asset ID
}

func New(dir string) *Service {
	s := &Service{Main: Mainnet(), Testing: Testnet(), Dial: device.OpenDefault, DialAir: device.OpenPaired, PairAir: device.Pair, paired: device.LoadPairing(dir), dir: dir, live: true,
		refresh: make(chan struct{}, 1),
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
		Assets: append([]Asset{}, s.assets...), Activity: []Entry{}, Waiting: s.waiting, Updated: s.updated, Update: s.update, Genuine: s.genuine,
		Pairing: s.pairing, Paired: s.paired.Known(), Wireless: s.dev != nil && s.dev.Wireless()}
	for i := len(s.entries) - 1; i >= 0; i-- {
		if e := s.entries[i]; e.Net == n.Name && s.mine(e.From) {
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
	if s.btc != nil && s.btc.Owns(from) {
		return true
	}
	return false
}

// Run follows the device and the networks until ctx ends.
func (s *Service) Run(ctx context.Context) {
	go s.chainLoop(ctx)
	for ctx.Err() == nil {
		s.poll()
		select {
		case <-ctx.Done():
		case <-time.After(700 * time.Millisecond):
		}
	}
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

func (s *Service) poll() {
	s.mu.Lock()
	if s.update != nil && s.update.running() {
		s.mu.Unlock() // the update has the device to itself
		return
	}
	d := s.dev
	s.mu.Unlock()
	if d != nil && d.Dead() {
		s.drop("")
		d = nil
	}
	if d == nil {
		n, err := s.Dial() // the cable goes first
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
		s.dev = d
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
	ask := s.genuine == "" && !st.Simulated && !st.Updater && !st.Busy
	s.mu.Unlock()
	if ask {
		g := s.checkGenuine(d)
		s.mu.Lock()
		s.genuine = g
		s.mu.Unlock()
	}
	if need {
		s.load(d)
	}
}

func (s *Service) forget() { s.assets, s.btc, s.held = nil, nil, nil }

// always shown, even when empty, because people look for them to receive.
var always = map[string]bool{"eth:USDC": true, "eth:USDT": true}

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
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.net() != n {
		return // changed meanwhile; the next poll loads again
	}
	s.btc, s.held = acct, map[string]*big.Int{}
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
	return l
}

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
		return "fake" // every ColdVault answers this
	}
	st, err := genuine.Check(genuine.Maker(), r, n)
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
func (s *Service) Refresh() { s.poke() }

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
		s.balances(ctx)
		s.track(ctx)
	}
}

func (s *Service) balances(ctx context.Context) {
	s.mu.Lock()
	n, list, acct := s.net(), append([]Asset{}, s.assets...), s.btc
	held := map[string]*big.Int{}
	for k, v := range s.held {
		held[k] = v
	}
	s.mu.Unlock()
	if len(list) == 0 || acct == nil {
		return
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	bal, bad := map[string]string{}, map[string]string{}
	run := func(id string, dec int, f func() (*big.Int, error)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := f()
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
		v, err := acct.Refresh(ctx)
		if err == nil {
			btc, _, err = acct.Receive()
		}
		return v, err
	})
	for _, e := range n.Evm {
		run(e.ID, 18, func() (*big.Int, error) { return e.Balance(ctx, eth) })
		wg.Add(1)
		go func() {
			defer wg.Done()
			found, err := e.TokenBalances(ctx, eth)
			mu.Lock()
			defer mu.Unlock()
			for _, t := range e.Tokens {
				id := e.ID + ":" + t.Address
				if err != nil {
					if held[id] != nil || always[e.ID+":"+t.Symbol] {
						bad[id] = err.Error()
					}
					continue
				}
				delete(held, id)
				v := new(big.Int)
				if found[t.Address] != nil {
					v = found[t.Address]
					held[id] = v
				}
				bal[id] = chain.FormatUnits(v, t.Decimals)
			}
		}()
	}
	wg.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.net() != n || s.btc != acct || len(s.assets) == 0 || s.assets[0].Address != eth {
		return // the device or network changed while we were asking
	}
	old := map[string]string{}
	for _, a := range s.assets {
		old[a.ID] = a.Balance
	}
	s.held = held
	s.assets = s.rows(n, eth, sol, btc)
	for i := range s.assets {
		a := &s.assets[i]
		if a.Error = bad[a.ID]; a.Error != "" {
			a.Balance = old[a.ID]
		} else {
			a.Balance = bal[a.ID]
		}
	}
	s.updated = time.Now()
}

func (s *Service) track(ctx context.Context) {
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
			done, err = n.Btc.Confirmed(ctx, e.Hash)
			ok = done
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
				s.entries[i].Status = map[bool]string{true: "confirmed", false: "failed"}[ok]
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
	return nil, Asset{}, nil, errors.New("unlock your ColdVault first")
}

func (s *Service) Prepare(ctx context.Context, id, to, amount string) (*Quote, error) {
	s.mu.Lock()
	n, a, _, err := s.asset(id)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	var rnd [12]byte
	rand.Read(rnd[:])
	q := &Quote{ID: hex.EncodeToString(rnd[:]), Asset: id, Symbol: a.Symbol, from: a.Address, made: time.Now()}
	if a.Coin == "btc" {
		if q.btc, err = s.account().Prepare(ctx, to, amount); err != nil {
			return nil, err
		}
		q.To, q.Network, q.FeeSym = to, n.BtcName, a.Symbol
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
	}
	s.mu.Lock()
	s.quote = q
	s.mu.Unlock()
	return q, nil
}

func (s *Service) account() *chain.BtcAccount { s.mu.Lock(); defer s.mu.Unlock(); return s.btc }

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
	defer s.wait("")
	var hash, on string
	if q.btc != nil {
		coin, _ := n.btcCoin()
		for i, c := range q.btc.In { // the device believes no amount it has not checked
			prev, err := q.btc.Previous(ctx, i)
			if err != nil {
				return nil, err
			}
			if err := d.Previous(i == 0, c.Vout, prev); err != nil {
				return nil, friendly(d, err)
			}
		}
		sig, err := d.Sign(coin, []uint32{84 | device.H, uint32(coin/device.TBTC) | device.H, device.H}, q.btc.Request())
		if err != nil {
			return nil, friendly(d, err)
		}
		s.wait("")
		if hash, err = q.btc.Broadcast(ctx, sig); err != nil {
			return nil, err
		}
	} else if q.sol != nil {
		msg, err := n.Sol.Message(ctx, q.sol)
		if err != nil {
			return nil, err
		}
		sig, err := d.Sign(device.SOL, s.solPath, msg)
		if err != nil {
			return nil, friendly(d, err)
		}
		s.wait("")
		if hash, err = n.Sol.Broadcast(ctx, msg, sig); err != nil {
			return nil, err
		}
	} else {
		sig, err := d.Sign(device.ETH, s.ethPath, q.eth.Unsigned())
		if err != nil {
			return nil, friendly(d, err)
		}
		s.wait("")
		if hash, err = q.evm.Broadcast(ctx, q.eth, sig); err != nil {
			return nil, err
		}
		on = q.evm.ID
	}
	e := Entry{Time: time.Now(), Net: n.Name, Coin: a.Coin, Symbol: q.Symbol, Amount: q.Amount, From: a.Address, To: q.To, Hash: hash, Status: "pending", Chain: on}
	s.mu.Lock()
	s.entries = append(s.entries, e)
	s.save()
	s.mu.Unlock()
	s.poke()
	return &e, nil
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
	acct := s.btc
	s.mu.Unlock()
	if err != nil {
		return err
	}
	coin, p := uint16(device.ETH), s.ethPath
	if a.Coin == "sol" {
		coin, p = device.SOL, s.solPath
	}
	if a.Coin == "btc" {
		addr, i, err := acct.Receive()
		if err != nil {
			return err
		}
		a.Address = addr
		coin, _ = n.btcCoin()
		p = []uint32{84 | device.H, uint32(coin/device.TBTC) | device.H, device.H, 0, i}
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
				return n.BtcTx, true
			}
			if net := n.byID(e.Chain); net != nil {
				return net.Tx, true
			}
		}
	}
	return "", false
}
