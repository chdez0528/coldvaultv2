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
	"sync"
	"time"

	"coldvault/app/internal/chain"
	"coldvault/app/internal/device"
)

type Net struct {
	Name, EthName, SolName string
	EthTx, SolTx           string // explorer links; %s is the transaction
	Eth                    *chain.Eth
	Sol                    *chain.Sol
	Test                   bool
}

func Mainnet() *Net {
	return &Net{Name: "mainnet", EthName: "Ethereum", SolName: "Solana",
		EthTx: "https://etherscan.io/tx/%s", SolTx: "https://explorer.solana.com/tx/%s",
		Eth: chain.NewEth("https://ethereum-rpc.publicnode.com", 1,
			chain.Token{Symbol: "USDC", Address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", Decimals: 6},
			chain.Token{Symbol: "USDT", Address: "0xdAC17F958D2ee523a2206206994597C13D831ec7", Decimals: 6}),
		Sol: chain.NewSol("https://api.mainnet-beta.solana.com")}
}

func Testnet() *Net {
	return &Net{Name: "testnet", EthName: "Ethereum Sepolia", SolName: "Solana Devnet", Test: true,
		EthTx: "https://sepolia.etherscan.io/tx/%s", SolTx: "https://explorer.solana.com/tx/%s?cluster=devnet",
		Eth: chain.NewEth("https://ethereum-sepolia-rpc.publicnode.com", 11155111,
			chain.Token{Symbol: "USDC", Address: "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238", Decimals: 6}),
		Sol: chain.NewSol("https://api.devnet.solana.com")}
}

// Asset is one row the person can hold, receive and send.
type Asset struct {
	ID      string `json:"id"` // eth, sol, or a token contract
	Coin    string `json:"coin"`
	Name    string `json:"name"`
	Symbol  string `json:"symbol"`
	Address string `json:"address"`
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
	Status  string    `json:"status"` // pending, confirmed, failed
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
	eth     *chain.EthTx
	sol     *chain.SolTx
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
}

type Service struct {
	Main, Testing *Net
	Dial          func() (*device.Device, error)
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
}

func New(dir string) *Service {
	s := &Service{Main: Mainnet(), Testing: Testnet(), Dial: device.OpenDefault, dir: dir, live: true,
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
		Assets: append([]Asset{}, s.assets...), Activity: []Entry{}, Waiting: s.waiting, Updated: s.updated, Update: s.update}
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
	s.dev, s.st, s.assets, s.quote, s.waiting, s.problem = nil, nil, nil, nil, "", problem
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
		n, err := s.Dial()
		if err != nil {
			return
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
		s.assets, s.quote = nil, nil // a locked wallet shows nothing
	}
	need := st.Unlocked && !st.Busy && s.assets == nil
	s.mu.Unlock()
	if need {
		s.load(d)
	}
}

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
	defer s.mu.Unlock()
	n := s.net()
	s.assets = []Asset{{ID: "eth", Coin: "eth", Name: n.EthName, Symbol: "ETH", Address: eth},
		{ID: "sol", Coin: "sol", Name: n.SolName, Symbol: "SOL", Address: sol}}
	for _, t := range n.Eth.Tokens {
		s.assets = append(s.assets, Asset{ID: t.Address, Coin: "eth", Name: t.Symbol + " on " + n.EthName, Symbol: t.Symbol, Address: eth})
	}
	s.poke()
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
	n, list := s.net(), append([]Asset{}, s.assets...)
	s.mu.Unlock()
	var wg sync.WaitGroup
	for i := range list {
		wg.Add(1)
		go func(a *Asset) {
			defer wg.Done()
			var v *big.Int
			var err error
			dec := 18
			if a.Coin == "sol" {
				dec = 9
				v, err = n.Sol.Balance(ctx, a.Address)
			} else if t := token(n, a.ID); t != nil {
				dec = t.Decimals
				v, err = n.Eth.TokenBalance(ctx, *t, a.Address)
			} else {
				v, err = n.Eth.Balance(ctx, a.Address)
			}
			if a.Error = ""; err != nil {
				a.Error = err.Error()
			} else {
				a.Balance = chain.FormatUnits(v, dec)
			}
		}(&list[i])
	}
	wg.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.net() != n || len(s.assets) != len(list) || len(list) == 0 || s.assets[0].Address != list[0].Address {
		return // the device or network changed while we were asking
	}
	s.assets, s.updated = list, time.Now()
}

func token(n *Net, id string) *chain.Token {
	for i := range n.Eth.Tokens {
		if n.Eth.Tokens[i].Address == id {
			return &n.Eth.Tokens[i]
		}
	}
	return nil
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
		if e.Coin == "sol" {
			done, ok, err = n.Sol.Confirmed(ctx, e.Hash)
			if err == nil && !done && time.Since(e.Time) > 3*time.Minute {
				done, ok = true, false // its blockhash has expired: it can no longer land
			}
		} else {
			done, ok, err = n.Eth.Confirmed(ctx, e.Hash)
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
	s.assets, s.quote = nil, nil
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
	if a.Coin == "sol" {
		if q.sol, err = n.Sol.Prepare(ctx, a.Address, to, amount); err != nil {
			return nil, err
		}
		q.To, q.Network, q.FeeSym, q.Fee = chain.Base58(q.sol.To[:]), n.SolName, "SOL", "0.000005"
		q.Amount = chain.FormatUnits(new(big.Int).SetUint64(q.sol.Lamports), 9)
	} else {
		t, dec := token(n, id), 18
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
		if q.eth, sent, err = n.Eth.Prepare(ctx, a.Address, q.To, amount, t); err != nil {
			return nil, err
		}
		q.Network, q.FeeSym, q.Fee, q.Amount = n.EthName, "ETH", chain.FormatUnits(q.eth.MaxFee(), 18), chain.FormatUnits(sent, dec)
	}
	s.mu.Lock()
	s.quote = q
	s.mu.Unlock()
	return q, nil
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
	if a.Address != q.from {
		return nil, errors.New("a different wallet is connected now. Review the payment again")
	}
	s.wait("sign")
	defer s.wait("")
	var hash string
	if q.sol != nil {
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
		if hash, err = n.Eth.Broadcast(ctx, q.eth, sig); err != nil {
			return nil, err
		}
	}
	e := Entry{Time: time.Now(), Net: n.Name, Coin: a.Coin, Symbol: q.Symbol, Amount: q.Amount, From: a.Address, To: q.To, Hash: hash, Status: "pending"}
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
	_, a, d, err := s.asset(id)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	coin, p := uint16(device.ETH), s.ethPath
	if a.Coin == "sol" {
		coin, p = device.SOL, s.solPath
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
			if e.Coin == "sol" {
				return n.SolTx, true
			}
			return n.EthTx, true
		}
	}
	return "", false
}
