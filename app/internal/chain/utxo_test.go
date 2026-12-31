package chain

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
)

// TestUtxoCoins pays with Litecoin, Dogecoin and Bitcoin Cash from two coins,
// on addresses number 5 and 9, and signs with the device's test signatures.
func TestUtxoCoins(t *testing.T) {
	lines, _ := os.ReadFile("../../../tests/vectors.txt")
	all := strings.Split(string(lines), "\n")
	for _, v := range vectors(t) {
		mk := map[string]func(string) *Btc{"6": NewLtc, "10": NewDoge, "11": NewBch}[v.coin]
		if mk == nil {
			continue
		}
		prev, _ := hex.DecodeString(strings.Fields(all[v.line-2])[2])
		id := sha256d(prev)
		slices.Reverse(id)
		txid := hex.EncodeToString(id)
		var b *Btc
		sent := ""
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			p := r.URL.Path
			a, _ := b.Account(v.pub)
			var own [2]string
			for i, at := range [2]int{5, 9} {
				k, _ := a.key(i, at)
				own[i] = strings.TrimPrefix(k.addr, "bitcoincash:")
			}
			push := func(raw string) string {
				sent = raw
				x, _ := hex.DecodeString(raw)
				if v.coin == "6" {
					x = strip2(x)
				}
				h := sha256d(x)
				slices.Reverse(h)
				return hex.EncodeToString(h)
			}
			switch {
			case strings.HasPrefix(p, "/dashboards/addresses/"):
				d := map[string]any{"addresses": map[string]any{own[0]: map[string]int{"output_count": 1}}}
				var u []map[string]any
				for i, a := range own {
					if strings.Contains(p, a) {
						u = append(u, map[string]any{"block_id": 9, "transaction_hash": txid, "index": i, "value": []int{100000000, 50000000}[i], "address": a})
					}
				}
				d["utxo"] = u
				json.NewEncoder(w).Encode(map[string]any{"data": d})
			case p == "/stats":
				fmt.Fprint(w, `{"data":{"suggested_transaction_fee_per_byte_sat":1}}`)
			case strings.HasPrefix(p, "/raw/transaction/"):
				fmt.Fprintf(w, `{"data":{"%s":{"raw_transaction":"%x"}}}`, txid, prev)
			case p == "/push/transaction":
				fmt.Fprintf(w, `{"data":{"transaction_hash":"%s"}}`, push(strings.TrimPrefix(string(body), "data=")))
			case strings.HasPrefix(p, "/dashboards/transaction/"):
				fmt.Fprintf(w, `{"data":{"%s":{"transaction":{"block_id":7}}}}`, strings.TrimPrefix(p, "/dashboards/transaction/"))
			case p == "/v1/fees/recommended":
				fmt.Fprint(w, `{"fastestFee":2,"halfHourFee":1.5}`)
			case p == "/tx/"+txid+"/raw":
				w.Write(prev)
			case p == "/tx":
				fmt.Fprint(w, push(string(body)))
			case strings.HasSuffix(p, "/status"):
				fmt.Fprint(w, `{"confirmed":true}`)
			case strings.HasSuffix(p, "/utxo"):
				i := flag(strings.Contains(p, own[1]))
				fmt.Fprintf(w, `[{"txid":"%s","vout":%d,"value":%d,"status":{"confirmed":true}}]`, txid, i, []int{100000000, 50000000}[i])
			case strings.Contains(p, own[0]) || strings.Contains(p, own[1]):
				fmt.Fprint(w, `{"chain_stats":{"funded_txo_count":1}}`)
			default:
				fmt.Fprint(w, `{}`)
			}
		}))
		b = mk(srv.URL)
		if b.chair != nil {
			b.chair.URL = srv.URL
		}
		ctx := context.Background()
		a, err := b.Account(v.pub)
		if err != nil {
			t.Fatal(err)
		}
		first, _, _ := a.Receive()
		if first != v.addr {
			t.Errorf("coin %s: address %s, device has %s", v.coin, first, v.addr)
		}
		bal, err := a.Refresh(ctx)
		if err != nil || bal.Uint64() != 150000000 || a.used != [2]int{6, 10} {
			t.Fatalf("coin %s: %v %v %v", v.coin, bal, a.used, err)
		}
		to := strings.Split(v.screen, "|")[2]
		q, err := a.Prepare(ctx, to, "1.2")
		if err != nil || len(q.In) != 2 || q.Change == 0 || q.index != 10 {
			t.Fatalf("coin %s: %+v %v", v.coin, q, err)
		}
		size := map[string]uint64{"6": 11 + 136 + 32 + 31, "10": 10 + 296 + 68, "11": 10 + 296 + 68}[v.coin]
		if rate := float64(q.Fee) / float64(size); rate < b.k.low || rate > 1.01*max(1.5, b.k.low) {
			t.Errorf("coin %s: %f per byte", v.coin, rate)
		}
		for i := range q.In {
			if got, err := q.Previous(ctx, i); err != nil || !bytes.Equal(got, prev) {
				t.Errorf("coin %s: earlier payment %v", v.coin, err)
			}
		}
		script, _ := b.Script(to)
		x := &BtcTx{a: a, In: q.In, pubs: q.pubs, To: script, Amount: 120000000, Change: 29900000, index: 3, Fee: 100000}
		if got := x.Request(); !bytes.Equal(got, v.req) {
			t.Errorf("coin %s: request\n%x\n%x", v.coin, got, v.req)
		}
		h, err := x.Broadcast(ctx, v.sig)
		if err != nil {
			t.Fatalf("coin %s: %v", v.coin, err)
		}
		if sent != v.envelope {
			if os.Getenv("COLDVAULT_ENVELOPES") != "" {
				fmt.Printf("%d %x %s %s\n", v.line, v.pub, sent, h)
			} else {
				t.Errorf("coin %s: broadcast %s", v.coin, sent)
			}
		}
		if ok, err := b.Confirmed(ctx, h); !ok || err != nil {
			t.Error(ok, err)
		}
		wrong := bytes.Clone(v.sig)
		wrong[60] ^= 1
		if _, err := x.Broadcast(ctx, wrong); err == nil {
			t.Error("accepted a wrong signature")
		}
		for _, bad := range []string{first, "", to[:len(to)-1], "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLz"} {
			if _, err := a.Prepare(ctx, bad, "0.1"); err == nil {
				t.Errorf("coin %s: accepted %q", v.coin, bad)
			}
		}
		srv.Close()
	}
}

func strip2(d []byte) []byte { // two inputs without scripts, outputs, witness
	p := 6 + 1 + 2*41 + 1
	for i := 0; i < 2; i++ {
		p += 9 + int(d[p+8])
	}
	return slices.Concat(d[:4], d[6:p], d[len(d)-4:])
}

func TestSpl(t *testing.T) {
	const me, to = "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk", "8SFqwqnq4whPhs8icwHA2hQg3hUoN1qrCLK1SBx3WKwe"
	const usdc = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
	// from @solana/spl-token
	for _, v := range [][4]string{{me, splPrograms[0], usdc, "5N3f1tj9v1vc5TUZ8S7mCAnVmjVKrfnzXWhxLaxyZAgt"}, {to, splPrograms[0], usdc, "CArvLpM8SDb5WgWGvUaUb6Bx1uSWPGHuYynPcT7CnmZJ"},
		{me, splPrograms[1], "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo", "AEcFjuNWuG77oVT5rxhLmpKomq3tDKo2qzr9SyDwkEA4"}, {to, splPrograms[1], "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo", "HamRgzTZ6S3eTVAG4ozHfVkNDnVZoGsv9YEfaYR5SHb7"}} {
		if got, err := tokenAccount(v[0], v[1], v[2]); err != nil || got != v[3] {
			t.Errorf("token account %s, want %s", got, v[3])
		}
	}
	on := map[int]bool{}
	for _, i := range []int{1, 6, 11, 16, 26, 36, 46, 51, 71, 76, 81, 91, 106, 111, 121, 126, 131, 141, 151, 156, 161, 166, 191} {
		on[i] = true
	}
	for i := 1; i < 200; i += 5 {
		if onCurve(bytes.Repeat([]byte{byte(i)}, 32)) != on[i] {
			t.Error("curve check ", i)
		}
	}

	lines, _ := os.ReadFile("../../../tests/vectors.txt")
	f := strings.Fields(strings.Split(string(lines), "\n")[8])
	req, _ := hex.DecodeString(f[3])
	sig, _ := hex.DecodeString(f[4])
	pay, _ := hex.DecodeString(f[5])
	s := &stub{t: t, routes: [][2]string{
		{splPrograms[0] + `"`, `{"result":{"value":[{"pubkey":"5N3f1tj9v1vc5TUZ8S7mCAnVmjVKrfnzXWhxLaxyZAgt","account":{"data":{"parsed":{"info":{"mint":"` + usdc + `","state":"initialized","tokenAmount":{"amount":"5000000","decimals":6}}}}}},` +
			`{"pubkey":"CArvLpM8SDb5WgWGvUaUb6Bx1uSWPGHuYynPcT7CnmZJ","account":{"data":{"parsed":{"info":{"mint":"` + usdc + `","state":"initialized","tokenAmount":{"amount":"7","decimals":6}}}}}}]}}`},
		{splPrograms[1] + `"`, `{"result":{"value":[]}}`}, {`"getAccountInfo"`, `{"result":{"value":null}}`}, {`"getBalance"`, `{"result":{"value":100000000}}`},
		{"getLatestBlockhash", `{"result":{"value":{"blockhash":"` + Base58(req[len(req)-32:]) + `"}}}`}, {"!sendTransaction", `{"result":"sent"}`}}}
	srv := httptest.NewServer(s)
	defer srv.Close()
	c, ctx := Spl{NewSol(srv.URL)}, context.Background()
	m, err := c.TokenBalances(ctx, me)
	if err != nil || len(m) != 1 || m[usdc].Uint64() != 5000000 {
		t.Fatal(m, err)
	}
	i := slices.IndexFunc(c.Tokens(), func(t Token) bool { return t.Address == usdc })
	d, err := c.Prepare(ctx, me, to, "", "1.5", &c.Tokens()[i])
	if err != nil || d.Fee.Uint64() != 5000+splRent {
		t.Fatal(d, err)
	}
	if got, err := c.Request(ctx, d); err != nil || !bytes.Equal(got, req) {
		t.Fatalf("request %v\n%x\n%x", err, got, req)
	}
	pub, _ := Key32(me)
	if _, err := c.Send(ctx, d, slices.Concat(pub[:], sig, pay)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Prepare(ctx, me, "CArvLpM8SDb5WgWGvUaUb6Bx1uSWPGHuYynPcT7CnmZJ", "", "1", &c.Tokens()[i]); err == nil {
		t.Fatal("accepted a token account as a wallet")
	}
}
