// Package chain builds, prices and broadcasts transactions. It holds no keys.
package chain

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"math/bits"
	"net/http"
	"strings"
	"time"
)

type rpc struct {
	URL string
	c   http.Client
}

func (r *rpc) call(ctx context.Context, out any, method string, params ...any) error {
	if params == nil {
		params = []any{}
	}
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", r.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := fetch(&r.c, req, "cannot reach the network. Check your internet connection")
	if err != nil {
		return err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return &Unclear{errors.New("the network node broke off its answer")}
	}
	var e struct {
		Result json.RawMessage
		Error  *struct {
			Message string
			Code    int
		}
	}
	if json.Unmarshal(b, &e) != nil {
		if res.StatusCode == 429 {
			return errors.New("the network node is limiting requests. Wait a minute and try again")
		}
		return unsure(res.StatusCode, fmt.Errorf("the network node answered with an error (%d)", res.StatusCode))
	}
	if e.Error != nil {
		return vague(e.Error.Message, errors.New(e.Error.Message))
	}
	if json.Unmarshal(e.Result, out) != nil {
		return &Unclear{errUnread}
	}
	return nil
}

// ParseUnits turns "1.5" into base units, exactly.
func ParseUnits(s string, dec int) (*big.Int, error) {
	s = strings.TrimSpace(s)
	w, f, dot := strings.Cut(s, ".")
	if s == "" || (w == "" && f == "") || (dot && f == "") || strings.Trim(w+f, "0123456789") != "" {
		return nil, errors.New("enter an amount like 0.25")
	}
	f = strings.TrimRight(f, "0")
	if len(f) > dec {
		return nil, fmt.Errorf("use at most %d decimal places", dec)
	}
	n, _ := new(big.Int).SetString("0"+w+f+strings.Repeat("0", dec-len(f)), 10)
	if n.Sign() == 0 {
		return nil, errors.New("enter an amount above zero")
	}
	return n, nil
}

func FormatUnits(n *big.Int, dec int) string {
	s := n.String()
	if len(s) <= dec {
		s = strings.Repeat("0", dec-len(s)+1) + s
	}
	return strings.TrimSuffix(strings.TrimRight(s[:len(s)-dec]+"."+s[len(s)-dec:], "0"), ".")
}

// Keccak256 is the original Keccak padding Ethereum uses, not SHA3-256.
func Keccak256(in []byte) (out [32]byte) {
	const rate = 136
	var a [25]uint64
	p := append(append([]byte{}, in...), 1)
	p = append(p, make([]byte, (rate-len(p)%rate)%rate)...)
	p[len(p)-1] |= 0x80
	for ; len(p) > 0; p = p[rate:] {
		for i := 0; i < rate/8; i++ {
			a[i] ^= binary.LittleEndian.Uint64(p[i*8:])
		}
		keccakF(&a)
	}
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint64(out[i*8:], a[i])
	}
	return
}

func keccakF(a *[25]uint64) {
	lfsr := byte(1)
	for round := 0; round < 24; round++ {
		var c [5]uint64
		for x := range c {
			c[x] = a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20]
		}
		for x := range c {
			d := c[(x+4)%5] ^ bits.RotateLeft64(c[(x+1)%5], 1)
			for y := 0; y < 25; y += 5 {
				a[x+y] ^= d
			}
		}
		x, y, t := 1, 0, a[1]
		for i := 0; i < 24; i++ {
			x, y = y, (2*x+3*y)%5
			a[x+5*y], t = bits.RotateLeft64(t, (i+1)*(i+2)/2), a[x+5*y]
		}
		for y := 0; y < 25; y += 5 {
			r := [5]uint64(a[y : y+5])
			for x := range r {
				a[y+x] = r[x] ^ (^r[(x+1)%5] & r[(x+2)%5])
			}
		}
		for j := 0; j < 7; j++ {
			if lfsr&1 != 0 {
				a[0] ^= 1 << (1<<j - 1)
			}
			hi := lfsr >> 7
			lfsr = lfsr<<1 ^ hi*0x71
		}
	}
}

const b58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

func Base58(b []byte) string {
	n, m, r := new(big.Int).SetBytes(b), new(big.Int), []byte{}
	for n.Sign() > 0 {
		n.DivMod(n, big.NewInt(58), m)
		r = append([]byte{b58[m.Int64()]}, r...)
	}
	for _, v := range b {
		if v != 0 {
			break
		}
		r = append([]byte{'1'}, r...)
	}
	return string(r)
}

// Key32 decodes a 32-byte Solana key and rejects anything non-canonical.
func Key32(s string) (k [32]byte, err error) {
	n := new(big.Int)
	for _, c := range s {
		i := strings.IndexRune(b58, c)
		if i < 0 || len(s) > 44 {
			return k, errors.New("this is not a valid Solana address")
		}
		n.Add(n.Mul(n, big.NewInt(58)), big.NewInt(int64(i)))
	}
	if n.BitLen() > 256 {
		return k, errors.New("this is not a valid Solana address")
	}
	n.FillBytes(k[:])
	if Base58(k[:]) != s {
		return k, errors.New("this is not a valid Solana address")
	}
	return k, nil
}
