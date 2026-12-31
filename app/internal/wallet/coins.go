package wallet

import (
	"context"
	"errors"
	"math/big"
	"slices"
	"strings"
	"time"

	"coldvault/app/internal/chain"
	"coldvault/app/internal/device"
)

// Alt is a network whose payments the device writes from facts we give it.
type Alt struct {
	chain.Client
	ID, Name, Symbol string
	Net              string // as the person knows the network
	Tx               string // explorer link
	Coin             uint16 // the device's number for it
	Path             []uint32
	Dec              int
	Memo             string // what the network calls its memo; "" when it has none
	Note             string // what to know before receiving
	Every            time.Duration
	Dies             time.Duration // a payment not seen by then can no longer happen; 0: unknown
	TokensOnly       bool          // the coin itself is listed elsewhere
}

// Utxo is a network that works like Bitcoin.
type Utxo struct {
	*chain.Btc
	ID, Name, Symbol, Tx string
	Coin                 uint16
	Path                 []uint32
	Every                time.Duration
}

func path(purpose, slip uint32, rest ...uint32) []uint32 {
	return append([]uint32{purpose | device.H, slip | device.H, device.H}, rest...)
}

func (n *Net) utxos() []*Utxo {
	coin, sym := n.btcCoin()
	return append([]*Utxo{{Btc: n.Btc, ID: "btc", Name: n.BtcName, Symbol: sym, Tx: n.BtcTx, Coin: coin, Path: path(84, uint32(coin/device.TBTC))}}, n.More...)
}
func (n *Net) utxo(id string) *Utxo {
	for _, u := range n.utxos() {
		if u.ID == id || (id == "" && u.ID == "btc") {
			return u
		}
	}
	return nil
}

// alt takes an asset ID: "trx" is the coin, "trx:T..." a token.
func (n *Net) alt(id string) (*Alt, *chain.Token) {
	net, addr, isToken := strings.Cut(id, ":")
	for _, a := range n.Alts {
		if a.ID != net {
			continue
		}
		if !isToken {
			if a.TokensOnly {
				return nil, nil
			}
			return a, nil
		}
		if h, ok := a.Client.(chain.Holder); ok {
			l := h.Tokens()
			if i := slices.IndexFunc(l, func(t chain.Token) bool { return t.Address == addr }); i >= 0 {
				return a, &l[i]
			}
		}
	}
	return nil, nil
}

const (
	minute = time.Minute
	h      = device.H
	limits = 10 * minute // Blockchair lets everyone ask only so often
)

func moreUtxos() []*Utxo {
	return []*Utxo{
		{chain.NewLtc("https://litecoinspace.org/api"), "ltc", "Litecoin", "LTC", "https://litecoinspace.org/tx/%s", device.LTC, path(84, 2), minute},
		{chain.NewDoge("https://api.blockchair.com/dogecoin"), "doge", "Dogecoin", "DOGE", "https://blockchair.com/dogecoin/transaction/%s", device.DOGE, path(44, 3), limits},
		{chain.NewBch("https://api.blockchair.com/bitcoin-cash"), "bch", "Bitcoin Cash", "BCH", "https://blockchair.com/bitcoin-cash/transaction/%s", device.BCH, path(44, 145), limits},
	}
}

func mainAlts(sol *chain.Sol) []*Alt {
	return []*Alt{
		{Client: chain.Spl{Sol: sol}, ID: "sol", Symbol: "SOL", Net: "Solana", Tx: "https://explorer.solana.com/tx/%s", Coin: device.SPL, Path: path(44, 501, h), Dec: 9, Every: minute, Dies: 5 * minute, TokensOnly: true},
		{Client: chain.NewXrp("https://s1.ripple.com:51234"), ID: "xrp", Name: "XRP Ledger", Symbol: "XRP", Net: "XRP Ledger", Tx: "https://xrpscan.com/tx/%s", Coin: device.XRP, Path: path(44, 144, 0, 0), Dec: 6, Memo: "Destination tag",
			Note: "The first payment opens the account and must be at least 1 XRP, which the network then keeps. You need no destination tag for this address.", Every: minute, Dies: 20 * minute},
		{Client: chain.NewTrx("https://api.trongrid.io"), ID: "trx", Name: "Tron", Symbol: "TRX", Net: "Tron", Tx: "https://tronscan.org/#/transaction/%s", Coin: device.TRX, Path: path(44, 195, 0, 0), Dec: 6,
			Note: "Tron tokens such as USDT use the same address. Sending a token costs TRX.", Every: minute, Dies: 20 * minute},
		{Client: chain.NewXlm("https://horizon.stellar.org", false), ID: "xlm", Name: "Stellar", Symbol: "XLM", Net: "Stellar", Tx: "https://stellar.expert/explorer/public/tx/%s", Coin: device.XLM, Path: path(44, 148), Dec: 7, Memo: "Memo",
			Note: "The first payment opens the account and must be at least 1 XLM, which the network then keeps. You need no memo for this address.", Every: minute, Dies: 20 * minute},
		{Client: chain.NewAda("https://api.koios.rest/api/v1"), ID: "ada", Name: "Cardano", Symbol: "ADA", Net: "Cardano", Tx: "https://cardanoscan.io/transaction/%s", Coin: device.ADA, Path: path(1852, 1815), Dec: 6,
			Note: "ADA that arrives together with Cardano tokens or NFTs stays where it is: this app cannot send it.", Every: 2 * minute, Dies: 3 * time.Hour},
		{Client: chain.NewDot("https://asset-hub-polkadot-rpc.publicnode.com"), ID: "dot", Name: "Polkadot", Symbol: "DOT", Net: "Polkadot Asset Hub", Tx: "https://assethub-polkadot.subscan.io/extrinsic/%s", Coin: device.DOT, Path: path(44, 354, h, h), Dec: 10,
			Note: "DOT lives on Polkadot Asset Hub. When an exchange asks, choose that network.", Every: minute},
		{Client: chain.NewTon("https://toncenter.com/api/v2"), ID: "ton", Name: "TON", Symbol: "TON", Net: "TON", Tx: "https://tonviewer.com/transaction/%s", Coin: device.TON, Path: path(44, 607), Dec: 9, Memo: "Comment",
			Note: "You need no comment or memo for this address.", Every: minute},
		{Client: chain.NewSui("https://graphql.mainnet.sui.io/graphql"), ID: "sui", Name: "Sui", Symbol: "SUI", Net: "Sui", Tx: "https://suiscan.xyz/mainnet/tx/%s", Coin: device.SUI, Path: path(44, 784, h, h), Dec: 9, Every: minute},
		{Client: chain.NewAtom("https://cosmos-rest.publicnode.com"), ID: "atom", Name: "Cosmos", Symbol: "ATOM", Net: "Cosmos Hub", Tx: "https://www.mintscan.io/cosmos/tx/%s", Coin: device.ATOM, Path: path(44, 118, 0, 0), Dec: 6, Memo: "Memo", Every: minute},
		{Client: chain.NewNear("https://rpc.mainnet.fastnear.com"), ID: "near", Name: "NEAR", Symbol: "NEAR", Net: "NEAR", Tx: "https://nearblocks.io/txns/%s", Coin: device.NEAR, Path: path(44, 397), Dec: 24, Every: 5 * minute, Dies: 26 * time.Hour},
		{Client: chain.NewApt("https://api.mainnet.aptoslabs.com/v1", false), ID: "apt", Name: "Aptos", Symbol: "APT", Net: "Aptos", Tx: "https://explorer.aptoslabs.com/txn/%s?network=mainnet", Coin: device.APT, Path: path(44, 637, h, h), Dec: 8, Every: minute, Dies: 20 * minute},
		{Client: chain.NewAlgo("https://mainnet-api.algonode.cloud", false), ID: "algo", Name: "Algorand", Symbol: "ALGO", Net: "Algorand", Tx: "https://explorer.perawallet.app/tx/%s", Coin: device.ALGO, Path: path(44, 283, h, h), Dec: 6, Memo: "Note",
			Note: "The first payment must be at least 0.1 ALGO, which the network then keeps.", Every: minute, Dies: 30 * minute},
		{Client: chain.NewHbar("https://mainnet-public.mirrornode.hedera.com", "https://node00.swirldslabs.com:443"), ID: "hbar", Name: "Hedera", Symbol: "HBAR", Net: "Hedera", Tx: "https://hashscan.io/mainnet/transaction/%s", Coin: device.HBAR, Path: path(44, 3030, 0, 0), Dec: 8, Memo: "Memo",
			Note: "The first payment opens the account. Some exchanges only send to accounts like 0.0.1234567, so start with a wallet or exchange that accepts an address starting with 0x.", Every: minute, Dies: 15 * minute},
		{Client: chain.NewFil("https://api.node.glif.io/rpc/v1"), ID: "fil", Name: "Filecoin", Symbol: "FIL", Net: "Filecoin", Tx: "https://filfox.info/en/message/%s", Coin: device.FIL, Path: path(44, 461, 0, 0), Dec: 18, Every: 2 * minute},
		{Client: chain.NewXtz("https://rpc.tzkt.io/mainnet", "https://api.tzkt.io"), ID: "xtz", Name: "Tezos", Symbol: "XTZ", Net: "Tezos", Tx: "https://tzkt.io/%s", Coin: device.XTZ, Path: path(44, 1729, h), Dec: 6, Every: minute, Dies: 4 * time.Hour},
		{Client: chain.NewKas("https://api.kaspa.org"), ID: "kas", Name: "Kaspa", Symbol: "KAS", Net: "Kaspa", Tx: "https://explorer.kaspa.org/txs/%s", Coin: device.KAS, Path: path(44, 111111, 0, 0), Dec: 8,
			Note: "Each payment you send later can spend only one amount you received. Many small payments cannot be sent together, so prefer few large ones.", Every: minute},
		{Client: chain.NewZec("https://api.blockchair.com/zcash"), ID: "zec", Name: "Zcash (public)", Symbol: "ZEC", Net: "Zcash", Tx: "https://blockchair.com/zcash/transaction/%s", Coin: device.ZEC, Path: path(44, 133, 0, 0), Dec: 8,
			Note: "This is a public address: anyone can see its payments, as with Bitcoin. Private Zcash is not supported.", Every: limits, Dies: 5 * time.Hour},
	}
}

func testAlts() []*Alt {
	return []*Alt{
		{Client: chain.NewXlm("https://horizon-testnet.stellar.org", true), ID: "xlm", Name: "Stellar Testnet", Symbol: "XLM", Net: "Stellar Testnet", Tx: "https://stellar.expert/explorer/testnet/tx/%s", Coin: device.XLM, Path: path(44, 148), Dec: 7, Memo: "Memo", Every: minute, Dies: 20 * minute},
		{Client: chain.NewApt("https://api.testnet.aptoslabs.com/v1", true), ID: "apt", Name: "Aptos Testnet", Symbol: "APT", Net: "Aptos Testnet", Tx: "https://explorer.aptoslabs.com/txn/%s?network=testnet", Coin: device.APT, Path: path(44, 637, h, h), Dec: 8, Every: minute, Dies: 20 * minute},
		{Client: chain.NewAlgo("https://testnet-api.algonode.cloud", true), ID: "algo", Name: "Algorand Testnet", Symbol: "ALGO", Net: "Algorand Testnet", Tx: "https://testnet.explorer.perawallet.app/tx/%s", Coin: device.ALGO, Path: path(44, 283, h, h), Dec: 6, Memo: "Note", Every: minute, Dies: 30 * minute},
	}
}

// loadMore asks the device about the coins beyond the first three. Older
// firmware refuses the ones it does not know, and those stay hidden.
func loadMore(d *device.Device, n *Net, accts map[string]*chain.BtcAccount) (addr map[string]string, err error) {
	addr = map[string]string{}
	var no *device.Refused
	for _, u := range n.More {
		pub, err := d.Account(u.Coin)
		if errors.As(err, &no) && no.Code != -5 {
			continue
		}
		if err != nil {
			return nil, err
		}
		a, err := u.Account(pub)
		if err != nil {
			return nil, err
		}
		if addr[u.ID], _, err = a.Receive(); err != nil {
			return nil, err
		}
		accts[u.ID] = a
	}
	for _, a := range n.Alts {
		if a.TokensOnly {
			continue
		}
		s, err := d.Address(a.Coin, a.Path, false)
		if errors.As(err, &no) && no.Code != -5 {
			continue
		}
		if err != nil {
			return nil, err
		}
		addr[a.ID] = s
	}
	return addr, nil
}

func (n *Net) byAlt(id string) *Alt {
	for _, a := range n.Alts {
		if a.ID == id {
			return a
		}
	}
	return nil
}

func (s *Service) addrOf(a *Alt, sol string, addrs map[string]string) string {
	if a.TokensOnly {
		return sol
	}
	return addrs[a.ID]
}

// look spaces out the questions about a waiting payment, further apart as it ages.
func (s *Service) look(e Entry, every time.Duration) bool {
	gap := max(every/6, time.Since(e.Time)/20)
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.asked[e.Hash]) < gap {
		return false
	}
	s.asked[e.Hash] = time.Now()
	return true
}

// dueNow tells whether it is time to ask about id again, and notes that we do.
func (s *Service) dueNow(id string, every time.Duration, now time.Time, force bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if every > 0 && !force && now.Before(s.next[id]) {
		return false
	}
	s.next[id] = now.Add(every)
	return true
}

func (q *Quote) take(a *Alt, d *chain.Draft) {
	dec := a.Dec
	if d.Token != nil {
		dec = d.Token.Decimals
	}
	q.alt, q.draft = a, d
	q.To, q.Memo, q.MemoName, q.Network = d.To, d.Memo, a.Memo, a.Net
	q.FeeSym, q.Fee, q.Amount = a.Symbol, chain.FormatUnits(d.Fee, a.Dec), chain.FormatUnits(d.Amount, dec)
}

func (q *Quote) sendAlt(ctx context.Context, d *device.Device, signed func()) (string, error) {
	req, err := q.alt.Request(ctx, q.draft)
	if err != nil {
		return "", err
	}
	ans, err := d.Sign(q.alt.Coin, q.alt.Path, req)
	if err != nil {
		return "", friendly(d, err)
	}
	signed()
	return q.alt.Send(ctx, q.draft, ans)
}

func holdings(ctx context.Context, a *Alt, addr string) (map[string]*big.Int, []chain.Token, error) {
	h, ok := a.Client.(chain.Holder)
	if !ok {
		return nil, nil, nil
	}
	m, err := h.TokenBalances(ctx, addr)
	return m, h.Tokens(), err
}
