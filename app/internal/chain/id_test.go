package chain

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"os"
	"strconv"
	"strings"
	"testing"
)

// payment rebuilds what ID needs from a test payment.
func payment(v vector) (c Client, d *Draft, ans []byte) {
	sig := v.sig
	switch v.coin {
	case "5", "8", "12", "17", "19", "24":
		sig = append(bytes.Clone(sig), make([]byte, 65-len(sig))...)
	}
	d, ans = &Draft{From: v.addr}, bytes.Join([][]byte{v.pub, sig, v.pay}, nil)
	switch v.coin {
	case "5":
		c = NewXrp("")
	case "7":
		c = NewXlm("", v.req[0] == 1)
	case "12":
		c = NewAtom("")
	case "14":
		c = NewApt("", false)
	case "20":
		c = NewDot("")
	case "23":
		c = NewZec("")
		p := zecPlan{}
		for q := v.req[46:]; len(q) >= 44; q = q[44:] {
			id := bytes.Clone(q[:32])
			for i, j := 0, 31; i < j; i, j = i+1, j-1 {
				id[i], id[j] = id[j], id[i]
			}
			p.coins = append(p.coins, chairCoin{Hash: hex.EncodeToString(id), Index: binary.LittleEndian.Uint32(q[32:])})
		}
		d.x, ans = p, v.sig
	case "24":
		c, d.x = NewKas(""), kasPlan{v.req[33:65], binary.LittleEndian.Uint32(v.req[65:]), binary.LittleEndian.Uint64(v.req[69:])}
	}
	return
}

// TestIDs: the number we work out before sending is the one the networks' own
// software gives the payment (tests/make-vectors/check-ids.mjs wrote ids.txt).
func TestIDs(t *testing.T) {
	want := map[string]string{}
	b, err := os.ReadFile("../../../tests/ids.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		n, id, _ := strings.Cut(l, " ")
		want[n] = id
	}
	n := 0
	for _, v := range vectors(t) {
		c, d, ans := payment(v)
		if c == nil {
			continue
		}
		n++
		id, err := c.ID(d, ans)
		if err != nil || id != want[strconv.Itoa(v.line)] {
			t.Errorf("line %d (coin %s): %s, want %s (%v)", v.line, v.coin, id, want[strconv.Itoa(v.line)], err)
		}
	}
	if n != len(want) || n == 0 {
		t.Errorf("%d payments, %d numbers", n, len(want))
	}
}
