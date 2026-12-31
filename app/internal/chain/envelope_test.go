package chain

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"
)

type vector struct {
	line          int
	coin, addr    string
	req, sig, pay []byte
	screen        string
	pub           []byte // public key, or key and chain code of the account
	envelope, id  string // as the networks' own software reads it back
}

// vectors joins the device's test payments with what the networks' own
// software makes of our finished transactions (see tests/make-vectors).
func vectors(t *testing.T) (l []vector) {
	read := func(f string) (l []string) {
		b, err := os.ReadFile("../../../tests/" + f)
		if err != nil {
			t.Fatal(err)
		}
		s := bufio.NewScanner(bytes.NewReader(b))
		s.Buffer(nil, 1<<20)
		for s.Scan() {
			l = append(l, s.Text())
		}
		return
	}
	un := func(s string) []byte { b, _ := hex.DecodeString(s); return b }
	v := read("vectors.txt")
	for _, s := range read("envelopes.txt") {
		var n int
		f := strings.Fields(s)
		fmt.Sscan(f[0], &n)
		x := strings.SplitN(v[n-1], " ", 7)
		if x[5] == "-" {
			x[5] = ""
		}
		l = append(l, vector{n, x[0], x[2], un(x[3]), un(x[4]), un(x[5]), x[6], un(f[1]), f[2], f[3]})
	}
	return
}

func wrap(v vector) (env []byte, id string, err error) {
	le := func(at int) uint64 { return binary.LittleEndian.Uint64(v.req[at:]) }
	sig := v.sig
	switch v.coin {
	case "5", "8", "12", "17", "19", "24":
		sig = append(append([]byte{}, sig...), make([]byte, 65-len(sig))...)
	}
	ans := bytes.Join([][]byte{v.pub, sig, v.pay}, nil)
	switch v.coin {
	case "5":
		env, err = xrpBlob(ans)
	case "7":
		env, err = xlmEnvelope(ans)
	case "8":
		env, id, err = trxEnvelope(ans)
	case "12":
		env, err = atomEnvelope(ans)
	case "13":
		env, id, err = nearEnvelope(ans)
	case "14":
		env, err = aptEnvelope(ans)
	case "15":
		env, id, err = algoEnvelope(ans)
	case "16":
		var a, b string
		a, b, id, err = suiEnvelope(ans)
		env = []byte(a + "." + b)
	case "17":
		n := int(v.req[0])
		amt := bytes.Clone(v.req[n+9 : n+25])
		for i, j := 0, 15; i < j; i, j = i+1, j-1 {
			amt[i], amt[j] = amt[j], amt[i]
		}
		d := &Draft{From: v.addr, To: filText(v.req[1 : n+1]), Amount: new(big.Int).SetBytes(amt), x: &filPlan{filGas{le(n + 25), le(n + 33), le(n + 41)}, le(n + 1)}}
		var m map[string]any
		m, id, err = filEnvelope(d, ans)
		env, _ = json.Marshal(m)
	case "18":
		var op string
		op, id, err = xtzEnvelope(ans)
		env, _ = hex.DecodeString(op)
	case "19":
		env, err = hbarEnvelope(ans)
	case "20":
		env, err = dotEnvelope(ans)
	case "21":
		var c *cell
		if c, err = tonEnvelope(v.addr, ans); err == nil {
			h, _ := c.hash()
			env, id = c.boc(), hex.EncodeToString(h)
		}
	case "22":
		env, id, err = adaEnvelope(ans)
	case "23":
		p := zecPlan{}
		for q := v.req[46:]; len(q) >= 44; q = q[44:] {
			id := bytes.Clone(q[:32])
			for i, j := 0, 31; i < j; i, j = i+1, j-1 {
				id[i], id[j] = id[j], id[i]
			}
			p.coins = append(p.coins, chairCoin{Hash: hex.EncodeToString(id), Index: binary.LittleEndian.Uint32(q[32:])})
		}
		env, err = zecEnvelope(p, v.sig)
	case "24":
		var m map[string]any
		m, err = kasEnvelope(kasPlan{v.req[33:65], binary.LittleEndian.Uint32(v.req[65:]), le(69)}, ans)
		env, _ = json.Marshal(m)
	default:
		return nil, "", nil
	}
	if id == "" {
		id = "-"
	}
	return
}

// TestEnvelopes: what we broadcast is what the networks' own software would.
// Set COLDVAULT_ENVELOPES to a file to write new ones, then check them with
// tests/make-vectors/check-envelopes.mjs before keeping them.
func TestEnvelopes(t *testing.T) {
	var out strings.Builder
	n := 0
	for _, v := range vectors(t) {
		if v.coin == "6" || v.coin == "10" || v.coin == "11" {
			continue // TestUtxoCoins
		}
		env, id, err := wrap(v)
		if err != nil {
			t.Fatalf("line %d: %v", v.line, err)
		}
		n++
		got := hex.EncodeToString(env)
		fmt.Fprintf(&out, "%d %x %s %s\n", v.line, v.pub, got, id)
		if got != v.envelope || id != v.id {
			if os.Getenv("COLDVAULT_ENVELOPES") == "" {
				t.Errorf("line %d (coin %s): envelope differs", v.line, v.coin)
			}
		}
	}
	if f := os.Getenv("COLDVAULT_ENVELOPES"); f != "" {
		os.WriteFile(f, []byte(out.String()), 0o644)
	}
	t.Logf("%d envelopes", n)
}
