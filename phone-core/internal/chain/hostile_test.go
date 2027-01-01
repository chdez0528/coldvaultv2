package chain

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const ethMe, ethYou = "0x52908400098527886E0F7030069857D2E4169EE7", "0x8617E340B3D01FA5F11F306F4090FD50E238070D"

// node is an Ethereum server whose answers a test can replace.
func node(t *testing.T, special map[string]func(w http.ResponseWriter), answers map[string]string) *Eth {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Method string }
		json.NewDecoder(r.Body).Decode(&q)
		if f := special[q.Method]; f != nil {
			f(w)
			return
		}
		if q.Method == "eth_getBlockByNumber" {
			fmt.Fprint(w, `{"result":{"baseFeePerGas":"0x1"}}`)
			return
		}
		v := map[string]string{"eth_chainId": "0x1", "eth_getBalance": "0x3635c9adc5dea00000", "eth_maxPriorityFeePerGas": "0x1", "eth_estimateGas": "0x5208", "eth_getTransactionCount": "0x0"}[q.Method]
		if a := answers[q.Method]; a != "" {
			v = a
		}
		fmt.Fprintf(w, `{"result":%q}`, v)
	}))
	t.Cleanup(s.Close)
	return NewEth(s.URL, 1)
}

var anySig = append(append(make([]byte, 31), 1), append(make([]byte, 31), 1, 0)...)

func TestWhatASendErrorMeans(t *testing.T) {
	ctx := context.Background()
	say := func(status int, body string) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) { w.WriteHeader(status); fmt.Fprint(w, body) }
	}
	for _, c := range []struct {
		name         string
		f            func(http.ResponseWriter)
		sent, unsure bool
	}{
		{"taken", say(200, `{"result":"0x12"}`), true, false}, // whatever number it claims
		{"already there", say(200, `{"error":{"message":"already known"}}`), true, false},
		{"refused", say(200, `{"error":{"message":"insufficient funds for gas * price + value"}}`), false, false},
		{"too many questions", say(429, `slow down`), false, false},
		{"answer lost", func(w http.ResponseWriter) { c, _, _ := w.(http.Hijacker).Hijack(); c.Close() }, false, true},
		{"gateway gave up", say(504, `<html>`), false, true},
		{"unreadable", say(200, `<html>`), false, true},
		{"node gave up waiting", say(200, `{"error":{"message":"request timed out"}}`), false, true},
	} {
		e := node(t, map[string]func(http.ResponseWriter){"eth_sendRawTransaction": c.f}, nil)
		tx, _, err := e.Prepare(ctx, ethMe, ethYou, "0.1", nil)
		if err != nil {
			t.Fatal(err)
		}
		want, _ := tx.ID(anySig)
		id, err := e.Broadcast(ctx, tx, anySig)
		if id != want || (err == nil) != c.sent || MaybeSent(err) != c.unsure {
			t.Errorf("%s: %s, %v, maybe %v", c.name, id, err, MaybeSent(err))
		}
	}
	e := node(t, nil, nil)
	tx, _, _ := e.Prepare(ctx, ethMe, ethYou, "0.1", nil)
	e.URL = "http://127.0.0.1:1" // nobody there: it never left
	if _, err := e.Broadcast(ctx, tx, anySig); err == nil || MaybeSent(err) {
		t.Error("offline: ", err)
	}
}

func TestFees(t *testing.T) {
	ctx := context.Background()
	e := node(t, nil, map[string]string{"eth_maxPriorityFeePerGas": "0x1cbd3a1d1000"}) // 0.66 ETH in all
	tx, _, err := e.Prepare(ctx, ethMe, ethYou, "5", nil)
	if err != nil || !e.Dear(tx, false) {
		t.Error("no warning about a high fee: ", err)
	}
	if _, _, err := node(t, nil, map[string]string{"eth_maxPriorityFeePerGas": "0x3cbd3a1d1000"}).Prepare(ctx, ethMe, ethYou, "5", nil); err == nil {
		t.Error("accepted an absurd fee")
	}
	e = node(t, nil, nil)
	if tx, _, err = e.Prepare(ctx, ethMe, ethYou, "5", nil); err != nil || e.Dear(tx, false) {
		t.Error("warned about a normal fee: ", err)
	}
}

// A server can lie, but it must not stop the app.
func TestNonsense(t *testing.T) {
	ctx := context.Background()
	huge, tok := "0x1"+strings.Repeat("0", 64), &Token{Symbol: "T", Address: ethYou, Decimals: 6}
	for _, v := range []string{huge, "-0x5", "0x-5", "-5"} {
		if _, _, err := node(t, nil, map[string]string{"eth_call": v}).Prepare(ctx, ethMe, ethYou, "max", tok); err == nil {
			t.Errorf("accepted a token balance of %s", v)
		}
	}
	serve := func(f func(r *http.Request) string) string {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, f(r)) }))
		t.Cleanup(s.Close)
		return s.URL
	}
	kas := NewKas(serve(func(r *http.Request) string {
		if strings.Contains(r.URL.Path, "utxos") {
			return fmt.Sprintf(`[{"outpoint":{"transactionId":"%s","index":0},"utxoEntry":{"amount":"0"}}]`, strings.Repeat("ab", 32))
		}
		return `{"priorityBucket":{"feerate":1}}`
	}))
	to := cashaddr("kaspa", append([]byte{0}, make([]byte, 32)...))
	for _, amount := range []string{"1", "max"} {
		if _, err := kas.Prepare(ctx, "x", to, "", amount, nil); err == nil {
			t.Error("Kaspa: spent a coin of nothing")
		}
	}
	tt := tokens2["tron"][0]
	trx := NewTrx(serve(func(*http.Request) string {
		return fmt.Sprintf(`{"data":[{"balance":5,"trc20":[{"%s":"1%s"}]}]}`, tt.Address, strings.Repeat("0", 90))
	}))
	from, dst := base58check(append([]byte{0x41}, make([]byte, 20)...)), base58check(append([]byte{0x41, 1}, make([]byte, 19)...))
	if _, err := trx.Prepare(ctx, from, dst, "", "max", &tt); err == nil {
		t.Error("Tron: accepted 10^90 units")
	}
	n := 0
	btc := NewBtc(serve(func(*http.Request) string {
		n++
		return `{"chain_stats":{"funded_txo_count":1,"spent_txo_count":1},"mempool_stats":{}}`
	}), false)
	a, err := btc.Account(append(secG.bytes(), make([]byte, 32)...))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Refresh(ctx); err == nil || n > btcMost {
		t.Errorf("Bitcoin: %d questions, %v", n, err)
	}
}

func TestStaysEncrypted(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"result":"0x5"}`) }))
	defer plain.Close()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, plain.URL, 307) }))
	defer s.Close()
	e := NewEth(s.URL, 1)
	e.c = *s.Client()
	if n, err := e.Balance(context.Background(), ethMe); err == nil {
		t.Error("followed the server to an open connection: ", n)
	}
}
