package wallet

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"coldvault/app/internal/chain"
	"coldvault/app/internal/device"
)

// Every coin in the list: the device gives the address that the network's own
// software gives for the published test words, and a payment goes through.
func TestMoreCoins(t *testing.T) {
	const addr = "127.0.0.1:47993"
	p := newPerson(t, t.TempDir(), addr)
	defer p.port.Unplug()
	p.restore(strings.Fields(strings.Repeat("abandon ", 11)+"about"), "13571357")
	d, err := device.Open(addr)
	if err != nil {
		t.Fatal(err)
	}
	n, accts := Mainnet(), map[string]*chain.BtcAccount{}
	addrs, err := loadMore(d, n, accts)
	d.Close()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile("../../../tests/vectors.txt")
	want := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) > 3 && f[0] != "prev" {
			want[f[0]] = f[2]
		}
	}
	seen := map[string]bool{}
	check := func(id string, coin uint16, link string) {
		if seen[id] || strings.Count(link, "%") != 1 {
			t.Errorf("%s: listed twice, or its link is wrong", id)
		}
		seen[id] = true
		if got := addrs[id]; got == "" || got != want[fmt.Sprint(coin)] {
			t.Errorf("%s: address %q, want %q", id, got, want[fmt.Sprint(coin)])
		}
	}
	for _, u := range n.More {
		check(u.ID, u.Coin, u.Tx)
	}
	for _, a := range n.Alts {
		if !a.TokensOnly {
			check(a.ID, a.Coin, a.Tx)
		}
	}
	if len(seen) != 19 {
		t.Errorf("%d coins", len(seen))
	}
	for _, e := range n.Evm {
		if seen[e.ID] {
			t.Error("same name twice: ", e.ID)
		}
		seen[e.ID] = true
	}
	if e := n.byID("hype"); e == nil || e.Coin != "HYPE" || len(e.Tokens) == 0 {
		t.Error("HyperEVM")
	}

	const to = "GD6ROJBYLKQMOW3E7N4M2YBPUHMZD7PL65VRHRMO24BOVSBV5H3BQRSL"
	sent := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch b, _ := io.ReadAll(r.Body); {
		case r.Method == "POST":
			sent <- string(b)
			fmt.Fprint(w, `{"hash":"abc"}`)
		case strings.HasPrefix(r.URL.Path, "/transactions/"):
			fmt.Fprint(w, `{"successful":true}`)
		case r.URL.Path == "/fee_stats":
			fmt.Fprint(w, `{"fee_charged":{"p95":"250"}}`)
		default:
			fmt.Fprint(w, `{"sequence":"41","subentry_count":0,"balances":[{"asset_type":"native","balance":"12.5"}]}`)
		}
	}))
	defer srv.Close()
	s := service(t, addr, &node{chainID: "0xaa36a7"})
	s.mu.Lock()
	s.Testing.Alts = testAlts()[:1]
	s.Testing.Alts[0].Client = chain.NewXlm(srv.URL, true)
	s.forget()
	s.mu.Unlock()
	xlm := func() (a Asset) {
		for _, x := range s.State().Assets {
			if x.ID == "xlm" {
				a = x
			}
		}
		return
	}
	until(t, "Stellar balance", func() bool { return xlm().Balance == "12.5" })
	if a := xlm(); a.Address != want["7"] || a.Memo != "Memo" || a.Error != "" {
		t.Fatalf("%+v", a)
	}
	ctx, res := context.Background(), make(chan error, 1)
	if _, err := s.Prepare(ctx, "eth", "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "77", "0.1"); err == nil {
		t.Fatal("a memo that cannot be sent was dropped silently")
	}
	q, err := s.Prepare(ctx, "xlm", to, "77001", "max")
	if err != nil || q.Amount != "11.499975" || q.Fee != "0.000025" || q.Memo != "77001" {
		t.Fatalf("%+v %v", q, err)
	}
	go func() { _, err := s.Send(ctx, q.ID); res <- err }()
	p.want("Review")
	for i := 0; p.title() != "Sign?"; i++ {
		if i > 8 {
			t.Fatal("no last page: ", p.title())
		}
		p.press(right)
	}
	p.hold(ok, 1700)
	if err := <-res; err != nil {
		t.Fatal(err)
	}
	f, _ := url.ParseQuery(<-sent)
	tx, err := base64.StdEncoding.DecodeString(f.Get("tx"))
	if err != nil || len(tx) < 100 {
		t.Fatal("unreadable payment", err)
	}
	until(t, "confirmation", func() bool {
		a := s.State().Activity
		return len(a) == 1 && a[0].Status == "confirmed" && a[0].Memo == "77001"
	})
	if l, ok := s.Link(s.State().Activity[0].Hash); !ok || !strings.Contains(l, "stellar.expert/explorer/testnet") {
		t.Fatal(l)
	}
	p.press(ok)
	go func() { res <- s.Verify("xlm") }()
	p.want("Your address")
	p.press(ok)
	if err := <-res; err != nil {
		t.Fatal(err)
	}
}

// A coin with a slow refresh keeps its last balance in between.
func TestDue(t *testing.T) {
	s, at := New(t.TempDir()), time.Now()
	if !s.dueNow("doge", limits, at, false) || s.dueNow("doge", limits, at.Add(minute), false) || !s.dueNow("doge", limits, at.Add(minute), true) || !s.dueNow("doge", limits, at.Add(12*minute), false) {
		t.Fatal("refresh times")
	}
}
