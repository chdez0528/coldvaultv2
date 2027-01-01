package chain

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// stub answers like a network's public server. A route is "part of the address
// or body|part of the body"; the first that fits wins.
type stub struct {
	t      *testing.T
	routes [][2]string
	sent   []byte // the last body that matched a route starting with "!"
}

func (s *stub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	all := r.Method + " " + r.URL.RequestURI() + " " + string(b)
	for _, x := range s.routes {
		k, send := strings.CutPrefix(x[0], "!")
		if !strings.Contains(all, k) {
			continue
		}
		if send {
			s.sent = b
		}
		if x[1] == "404" {
			w.WriteHeader(404)
			return
		}
		io.WriteString(w, x[1])
		return
	}
	s.t.Errorf("unexpected question: %.300s", all)
	w.WriteHeader(500)
}

type cut [2]int // a part of the request where our own choice differs from the test payment's

// TestClients follows one payment per network: from the server's answers to
// the request the device reads, and from its answer to what is broadcast.
func TestClients(t *testing.T) {
	clock := int64(0)
	now = func() time.Time { return time.Unix(clock, 0) }
	defer func() { now = time.Now }()
	vs := map[int]vector{}
	for _, v := range vectors(t) {
		vs[v.line] = v
	}
	usdt := &Token{Symbol: "USDT", Address: "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", Decimals: 6}
	hx := strings.Repeat
	xrpOK := `{"result":{"account_data":{"Balance":"100000000","Sequence":77,"OwnerCount":2,"Flags":0},"status":"success"}}`
	for _, c := range []struct {
		line   int
		c      func(url string) Client
		tok    *Token
		clock  int64
		fee    string // ours
		skip   []cut
		routes [][2]string
		body   func(v vector) string // in the broadcast
		hash   string                // "": the envelope's
	}{
		{line: 1, c: func(u string) Client { return NewXrp(u) }, fee: "12", routes: [][2]string{
			{`"account_info"`, xrpOK}, {`"fee"`, `{"result":{"drops":{"open_ledger_fee":"10"}}}`},
			{`"server_info"`, `{"result":{"info":{"validated_ledger":{"reserve_base_xrp":1,"reserve_inc_xrp":0.2}}}}`},
			{`"ledger_current"`, `{"result":{"ledger_current_index":89999925}}`}, {`!"submit"`, `{"result":{"engine_result":"tesSUCCESS"}}`},
			{`"tx"`, `{"result":{"validated":true,"meta":{"TransactionResult":"tesSUCCESS"}}}`}},
			body: func(v vector) string { return strings.ToUpper(v.envelope) }, hash: "*"},
		{line: 5, c: func(u string) Client { return NewXlm(u, false) }, clock: 1900000000 - 300, fee: "100", routes: [][2]string{
			{"/accounts/GB3J", `{"sequence":"184467440737","subentry_count":1,"balances":[{"asset_type":"credit_alphanum4","balance":"3.0"},{"asset_type":"native","balance":"100.0000000","selling_liabilities":"0.0000000"}]}`},
			{"/accounts/", `{"sequence":"1","balances":[{"asset_type":"native","balance":"5.0"}],"data":{}}`},
			{"/fee_stats", `{"fee_charged":{"p95":"100"}}`}, {"!POST /transactions", `{"hash":"abc","successful":true}`}, {"/transactions/264a9acf27d54f16c424b3bb5ffdc8d31fb79be97c7efb53520450ca4870e586", `{"successful":true}`}},
			body: func(v vector) string { return "tx=" }, hash: "264a9acf27d54f16c424b3bb5ffdc8d31fb79be97c7efb53520450ca4870e586", skip: []cut{{46, 54}}},
		{line: 7, c: func(u string) Client { return NewTrx(u) }, fee: "400000", skip: []cut{{10, 26}}, routes: [][2]string{
			{"/v1/accounts/", `{"data":[{"balance":100000000,"trc20":[]}]}`},
			{"getnowblock", `{"blockID":"000000000000a1b20102030405060708` + hx("0", 32) + `","block_header":{"raw_data":{"timestamp":1800000000000}}}`},
			{"!broadcasthex", `{"result":true}`}, {"gettransactioninfobyid", `{"id":"x","blockNumber":5,"receipt":{}}`}}, body: func(v vector) string { return v.envelope }},
		{line: 8, c: func(u string) Client { return NewTrx(u) }, tok: usdt, fee: "30400000", skip: []cut{{10, 26}}, routes: [][2]string{
			{"/v1/accounts/", `{"data":[{"balance":100000000,"trc20":[{"TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t":"99999999999"}]}]}`},
			{"triggerconstantcontract", `{"result":{"result":true},"energy_used":250000,"transaction":{"ret":[{}]}}`},
			{"getchainparameters", `{"chainParameter":[{"key":"x"},{"key":"getEnergyFee","value":100}]}`},
			{"getnowblock", `{"blockID":"000000000000a1b20102030405060708` + hx("0", 32) + `","block_header":{"raw_data":{"timestamp":1800000000000}}}`},
			{"!broadcasthex", `{"result":true}`}, {"gettransactioninfobyid", `{"id":"x","blockNumber":5,"receipt":{"result":"SUCCESS"}}`}}, body: func(v vector) string { return v.envelope }},
		{line: 21, c: func(u string) Client { return NewAtom(u) }, fee: "2500", skip: []cut{{36, 44}}, routes: [][2]string{
			{"/bank/", `{"balance":{"denom":"uatom","amount":"90000000"}}`}, {"gas_price", `{"price":{"denom":"uatom","amount":"0.0083334"}}`},
			{"/auth/", `{"account":{"@type":"/cosmos.auth.v1beta1.BaseAccount","account_number":"424242","sequence":"3"}}`},
			{"!POST /cosmos/tx", `{"tx_response":{"txhash":"X","code":0}}`}, {"GET /cosmos/tx", `{"tx_response":{"height":"77","code":0}}`}},
			body: func(v vector) string {
				b, _ := hex.DecodeString(v.envelope)
				return base64.StdEncoding.EncodeToString(b)
			}, hash: "*"},
		{line: 23, c: func(u string) Client { return NewNear(u) }, fee: exp10(22).String(), routes: [][2]string{
			{"view_account", `{"result":{"amount":"9000000000000000000000000","storage_usage":182}}`},
			{"view_access_key", `{"result":{"nonce":98,"block_hash":"` + Base58(bytes.Repeat([]byte{6}, 32)) + `"}}`},
			{"!send_tx", `{"result":{"final_execution_status":"INCLUDED"}}`}, {`"tx"`, `{"result":{"final_execution_status":"FINAL","status":{"SuccessValue":""}}}`}},
			body: func(v vector) string {
				b, _ := hex.DecodeString(v.envelope)
				return base64.StdEncoding.EncodeToString(b)
			}},
		{line: 24, c: func(u string) Client { return NewApt(u, false) }, clock: 1900000000 - 300, fee: "300000", skip: []cut{{49, 57}}, routes: [][2]string{
			{"/balance/", `900000000`}, {"/estimate_gas_price", `{"gas_estimate":100}`}, {"GET /accounts/", `{"sequence_number":"5"}`},
			{"!POST /transactions", `{"hash":"0xaa"}`}, {"/by_hash/", `{"type":"user_transaction","success":true}`}}, body: raw, hash: "0x9ad462111be584a769b7f26e8a863cd437e302d5f142878ac8e4e04e5221c5d0"},
		{line: 26, c: func(u string) Client { return NewAlgo(u, true) }, fee: "1000", skip: []cut{{57, 65}}, routes: [][2]string{
			{"/v2/accounts/", `{"amount":9000000,"min-balance":100000}`}, {"/params", `{"min-fee":1000,"last-round":50000000}`},
			{"!POST /v2/transactions", `{"txId":"x"}`}, {"/pending/", `{"confirmed-round":7,"pool-error":""}`}}, body: raw},
		{line: 27, c: func(u string) Client { return NewSui(u) }, fee: "6000000", skip: []cut{{48, 56}}, routes: [][2]string{
			{"referenceGasPrice", `{"data":{"address":{"balance":{"totalBalance":"2000000000"},"objects":{"nodes":[` +
				`{"address":"0x` + hx("02", 32) + `","version":@V2,"digest":"@D2","contents":{"json":{"balance":"600000000"}}},{"address":"0x` + hx("01", 32) + `","version":@V1,"digest":"@D1","contents":{"json":{"balance":"1400000000"}}}]}},"epoch":{"referenceGasPrice":"750"}}}`},
			{"!executeTransaction", `{"data":{"executeTransaction":{"effects":{"digest":"x","status":"SUCCESS"}}}}`}, {"transaction(digest", `{"data":{"transaction":{"effects":{"status":"SUCCESS"}}}}`}},
			body: func(v vector) string {
				b, _ := hex.DecodeString(v.envelope)
				a, _, _ := strings.Cut(string(b), ".")
				return a
			}},
		{line: 28, c: func(u string) Client { return NewFil(u) }, fee: "315000000000", routes: [][2]string{
			{"WalletBalance", `{"result":"9000000000000000000"}`}, {"GasEstimateMessageGas", `{"result":{"GasLimit":1680000,"GasFeeCap":"120000","GasPremium":"100000"}}`}, {"MpoolGetNonce", `{"result":@N}`},
			{"!MpoolPush", `{"result":{"/":""}}`}, {"StateSearchMsg", `{"result":{"Receipt":{"ExitCode":0}}}`}},
			body: func(v vector) string { b, _ := hex.DecodeString(v.envelope); return string(b) }},
		{line: 31, c: func(u string) Client { return NewXtz(u, u) }, fee: "65850", skip: []cut{{33, 49}, {57, 73}}, routes: [][2]string{
			{"tz1VQA4RP4fLjEEMW2FR4pE9kAg5abb5h5GL/balance", `"9000000"`}, {"/balance", `"0"`}, {"/manager_key", `null`}, {"/counter", `"999"`},
			{"/hash", `"` + base58check(append([]byte{1, 0x34}, bytes.Repeat([]byte{2}, 32)...)) + `"`}, {"!/injection/operation", `"oo"`}, {"/status", `true`}}, body: func(v vector) string { return v.envelope }},
		{line: 35, c: func(u string) Client { return NewHbar(u, u) }, fee: "20000000", skip: []cut{{24, 32}, {44, 52}}, routes: [][2]string{
			{"/accounts/0xC283", `{"account":"0.0.@ME","balance":{"balance":900000000},"deleted":false}`}, {"/accounts/0.0.800", `{"account":"0.0.800","balance":{"balance":1}}`},
			{"/blocks", `{"blocks":[{"timestamp":{"from":"1.0","to":"1900000000.000000123"}}]}`}, {"!cryptoTransfer", "\x00\x00\x00\x00\x02\x10\x05\x80\x00\x00\x00\x01x"},
			{"/transactions/0.0.", `{"transactions":[{"result":"SUCCESS"}]}`}}, body: raw, hash: "*"},
		{line: 36, c: func(u string) Client { return NewDot(u) }, fee: "200000000", skip: []cut{{40, 42}}, routes: [][2]string{
			{"chain_getFinalizedHead", `{"result":"0x` + hx("02", 32) + `"}`}, {"chain_getHeader", `{"result":{"number":"0x64"}}`},
			{"state_getRuntimeVersion", `{"result":{"specName":"statemint","specVersion":2000004,"transactionVersion":15}}`}, {"system_accountNextIndex", `{"result":300}`},
			{"state_getStorage", `{"result":"0x2d010000` + hx("00", 12) + "0010a5d4e8" + hx("00", 11) + hx("00", 48) + `"}`}, {"!author_submitExtrinsic", `{"result":"0x"}`}},
			body: func(v vector) string { return v.envelope }, hash: "*"},
		{line: 38, c: func(u string) Client { c := NewTon(u); c.Gap = 0; return c }, clock: 1900000000 - 300, fee: "20000000", routes: [][2]string{
			{"getWalletInformation", `{"ok":true,"result":{"wallet":false,"balance":"9000000000","account_state":"uninitialized"}}`}, {"!sendBoc", `{"ok":true,"result":{"@type":"ok"}}`}},
			body: func(v vector) string {
				b, _ := hex.DecodeString(v.envelope)
				return base64.StdEncoding.EncodeToString(b)
			}},
		{line: 42, c: func(u string) Client { return NewAda(u) }, fee: "169021", skip: []cut{{38, 46}}, routes: [][2]string{
			{"address_info", `[{"balance":"9669021","utxo_set":[{"tx_hash":"` + hx("07", 32) + `","tx_index":1,"value":"8000000","asset_list":[{"policy_id":"x"}],"reference_script":null},{"tx_hash":"` + hx("01", 32) + `","tx_index":0,"value":"1669021","asset_list":[],"reference_script":null}]}]`},
			{"/tip", `[{"abs_slot":169996400}]`}, {"!/submittx", `"x"`}, {"/tx_status", `[{"tx_hash":"x","num_confirmations":3}]`}}, body: raw},
		{line: 43, c: func(u string) Client { return NewKas(u) }, fee: "@", skip: []cut{{85, 93}}, routes: [][2]string{
			{"/utxos", `[{"outpoint":{"transactionId":"` + hx("07", 32) + `","index":3},"utxoEntry":{"amount":"1000000000"}},{"outpoint":{"transactionId":"` + hx("08", 32) + `","index":0},"utxoEntry":{"amount":"2000000000"}}]`},
			{"/info/fee-estimate", `{"priorityBucket":{"feerate":1.0,"estimatedSeconds":1}}`}, {"!POST /transactions", `{"transactionId":"aa"}`}, {"GET /transactions/0fd04e456a219e0187460674b65894c1767f86f49661b41300096e9dcdbdbe62", `{"is_accepted":true}`}},
			body: func(v vector) string { return `"41` + hex.EncodeToString(v.sig) }, hash: "0fd04e456a219e0187460674b65894c1767f86f49661b41300096e9dcdbdbe62"},
		{line: 45, c: func(u string) Client { return NewZec(u) }, fee: "10000", skip: []cut{{29, 37}}, routes: [][2]string{
			{"/dashboards/address/", `{"data":{"@FROM":{"address":{"balance":100000000},"utxo":[{"block_id":-1,"transaction_hash":"` + hx("09", 32) + `","index":0,"value":900000000},{"block_id":5,"transaction_hash":"` + hx("01", 32) + `","index":2,"value":100000000}]}},"context":{"state":3699920}}`},
			{"!/push/transaction", `{"data":{"transaction_hash":"` + hx("ab", 32) + `"}}`}, {"/dashboards/transaction/", `{"data":{"420c340a1738d7fcd1f9e5f38832ff6518af0b14eb443c181190e79b9cd7fa89":{"transaction":{"block_id":5}}}}`}}, body: func(v vector) string { return v.envelope }, hash: "420c340a1738d7fcd1f9e5f38832ff6518af0b14eb443c181190e79b9cd7fa89"},
	} {
		v := vs[c.line]
		screen := strings.Split(v.screen, "|")
		amount, _, _ := strings.Cut(screen[1], " ")
		to, memo := screen[2], ""
		for _, l := range screen[3:] {
			if _, m, ok := strings.Cut(l, ": "); ok && !strings.HasPrefix(l, "New account") {
				memo = strings.Trim(m, `"`)
			} else if m, ok := strings.CutPrefix(l, "Tag "); ok {
				memo = m
			}
		}
		if v.coin == "5" {
			memo = "12345"
		}
		if c.line == 8 && !strings.HasPrefix(to, "T") {
			t.Fatal(v.screen)
		}
		name := fmt.Sprintf("line %d, coin %s", c.line, v.coin)
		for i := range c.routes {
			r := strings.NewReplacer("@FROM", v.addr, "@ME", fmt.Sprint(uint64le(v.req, 0)))
			if v.coin == "16" {
				o := v.req[57:]
				r = strings.NewReplacer("@V1", fmt.Sprint(uint64le(o, 32)), "@D1", Base58(o[40:72]), "@V2", fmt.Sprint(uint64le(o, 104)), "@D2", Base58(o[112:144]))
			}
			if v.coin == "17" {
				r = strings.NewReplacer("@N", fmt.Sprint(uint64le(v.req, 1+int(v.req[0]))))
			}
			c.routes[i][1] = r.Replace(c.routes[i][1])
		}
		s := &stub{t: t, routes: c.routes}
		srv := httptest.NewServer(s)
		cl, ctx := c.c(srv.URL), context.Background()
		clock = c.clock
		d, err := cl.Prepare(ctx, v.addr, to, memo, amount, c.tok)
		if err != nil {
			t.Errorf("%s: prepare %s to %s: %v", name, amount, to, err)
			srv.Close()
			continue
		}
		if d.To != to || (c.fee != "@" && d.Fee.String() != c.fee) {
			t.Errorf("%s: to %s, fee %s", name, d.To, d.Fee)
		}
		req, err := cl.Request(ctx, d)
		if err != nil {
			t.Errorf("%s: request: %v", name, err)
		}
		got, want := bytes.Clone(req), bytes.Clone(v.req)
		if len(got) == len(want) {
			for _, k := range c.skip {
				clear(got[k[0]:k[1]])
				clear(want[k[0]:k[1]])
			}
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s: request\n%x\n%x", name, got, want)
		}
		sig := v.sig
		if len(sig) == 64 && strings.Contains(" 5 8 12 17 19 24 ", " "+v.coin+" ") {
			sig = append(bytes.Clone(sig), 0)
		} else if v.coin == "24" {
			sig = append(bytes.Clone(sig), make([]byte, 33)...)
		}
		ans := bytes.Join([][]byte{v.pub, sig, v.pay}, nil)
		if v.coin == "23" {
			ans = v.sig
		}
		if p, ok := d.x.(*filPlan); ok && p.limit != 2100000 {
			t.Errorf("%s: gas %+v", name, p)
		}
		h, err := cl.Send(ctx, d, ans)
		if err != nil {
			t.Errorf("%s: send: %v", name, err)
		}
		if c.hash == "" {
			c.hash = v.id
		}
		if c.hash != "*" && h != c.hash {
			t.Errorf("%s: hash %s", name, h)
		}
		sent := string(s.sent)
		if v.coin == "17" { // same content, whatever its order
			var a struct{ Params []json.RawMessage }
			json.Unmarshal(s.sent, &a)
			sent = string(a.Params[0])
		}
		if !strings.Contains(sent, c.body(v)) {
			t.Errorf("%s: broadcast %.200q", name, sent)
		}
		if v.coin != "20" && v.coin != "21" { // these go by the account's count
			if done, ok, err := cl.Confirmed(ctx, h, d.Ref); !done || !ok || err != nil {
				t.Errorf("%s: confirmed %v %v %v", name, done, ok, err)
			}
		}
		for _, bad := range []string{"", v.addr, to[:len(to)-1], to + "a", "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"} {
			if v.coin == "13" || (v.coin == "19" && strings.HasPrefix(bad, "0.0")) {
				continue // names: any spelling may exist
			}
			if _, err := cl.Prepare(ctx, v.addr, bad, "", "1.1", c.tok); err == nil {
				t.Errorf("%s: accepted %q", name, bad)
			}
		}
		if _, err := cl.Prepare(ctx, v.addr, to, memo, "1000000", c.tok); err == nil {
			t.Errorf("%s: accepted more than the balance", name)
		}
		srv.Close()
	}
}
func raw(v vector) string { b, _ := hex.DecodeString(v.envelope); return string(b) }
func uint64le(b []byte, at int) (n uint64) {
	for i := 7; i >= 0; i-- {
		n = n<<8 | uint64(b[at+i])
	}
	return
}
