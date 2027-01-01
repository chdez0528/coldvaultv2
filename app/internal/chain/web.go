package chain

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

var now = time.Now // tests stop the clock

// Draft is a payment for a coin whose device code writes the payment itself.
type Draft struct {
	From, To, Memo string   // To as the device will show it
	Amount, Fee    *big.Int // in the coin's smallest unit
	Token          *Token   // nil: the network's own coin
	Ref            string   // what Confirmed needs besides the hash
	x              any
}

// Client follows one address on one network. It holds no keys.
type Client interface {
	Balance(ctx context.Context, addr string) (*big.Int, error)
	// Prepare checks a payment and prices it. amount is decimal, or "max".
	Prepare(ctx context.Context, from, to, memo, amount string, tok *Token) (*Draft, error)
	// Request is what the device reads, made just before signing.
	Request(ctx context.Context, d *Draft) ([]byte, error)
	// ID is the number the network will know the payment by, worked out here from the
	// device's answer, so that it is known before anything is sent.
	ID(d *Draft, answer []byte) (string, error)
	// Send wraps the device's answer in the network's format and broadcasts it. Doing it
	// twice with the same answer pays once. See Unclear for what an error means.
	Send(ctx context.Context, d *Draft, answer []byte) (hash string, err error)
	Confirmed(ctx context.Context, hash, ref string) (done, ok bool, err error)
}

// Holder is a Client whose network also carries tokens the device knows.
type Holder interface {
	Client
	Tokens() []Token
	TokenBalances(ctx context.Context, addr string) (map[string]*big.Int, error)
}

type web struct {
	URL  string
	Name string
	Gap  time.Duration // at least this long between questions
	c    http.Client
	mu   sync.Mutex
	next time.Time
}

// refusal is an answer other than success.
type refusal struct {
	Status int
	Body   string
	name   string
}

func (r *refusal) Error() string {
	if r.Status == 429 || r.Status == 430 || r.Status == 402 {
		return "the " + r.name + " server is limiting requests. Wait a few minutes and try again"
	}
	return fmt.Sprintf("the %s server refused: %.160s", r.name, strings.TrimSpace(r.Body))
}
func missing(err error) bool { var r *refusal; return errors.As(err, &r) && r.Status == 404 }

func (w *web) wait(ctx context.Context) error {
	if w.Gap == 0 {
		return nil
	}
	w.mu.Lock()
	at := w.next
	if now := time.Now(); at.Before(now) {
		at = now
	}
	w.next = at.Add(w.Gap)
	w.mu.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(time.Until(at)):
		return nil
	}
}

func (w *web) ask(ctx context.Context, method, path, kind string, body []byte) ([]byte, error) {
	if err := w.wait(ctx); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, method, w.URL+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if kind != "" {
		r.Header.Set("Content-Type", kind)
	}
	res, err := fetch(&w.c, r, "cannot reach the "+w.Name+" network. Check your internet connection")
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	const max = 8 << 20
	d, err := io.ReadAll(io.LimitReader(res.Body, max+1))
	if err != nil || len(d) > max {
		return nil, &Unclear{fmt.Errorf("the %s server broke off its answer", w.Name)}
	}
	if res.StatusCode/100 != 2 {
		return nil, unsure(res.StatusCode, &refusal{res.StatusCode, string(d), w.Name})
	}
	return d, nil
}
func (w *web) unread() error {
	return &Unclear{fmt.Errorf("the %s server sent an unreadable answer", w.Name)}
}
func (w *web) get(ctx context.Context, path string, out any) error {
	d, err := w.ask(ctx, "GET", path, "", nil)
	if err == nil && json.Unmarshal(d, out) != nil {
		err = w.unread()
	}
	return err
}
func (w *web) post(ctx context.Context, path string, in, out any) error {
	b, _ := json.Marshal(in)
	d, err := w.ask(ctx, "POST", path, "application/json", b)
	if err == nil && json.Unmarshal(d, out) != nil {
		err = w.unread()
	}
	return err
}

// u64 reads numbers that some servers send as text.
type u64 uint64

func (u *u64) UnmarshalJSON(b []byte) error {
	n, ok := new(big.Int).SetString(strings.Trim(string(b), `"`), 10)
	if !ok || !n.IsUint64() {
		return errors.New("not a number")
	}
	*u = u64(n.Uint64())
	return nil
}
func (u u64) big() *big.Int  { return new(big.Int).SetUint64(uint64(u)) }
func ubig(v uint64) *big.Int { return new(big.Int).SetUint64(v) }

// spend turns the typed amount into units, leaving keep (what the network
// wants to stay behind) and the fee.
func spend(bal, keep, fee *big.Int, amount string, dec int, sym string) (*big.Int, error) {
	most := new(big.Int).Sub(bal, fee)
	most.Sub(most, keep)
	if most.Sign() < 0 {
		most.SetInt64(0)
	}
	n := most
	if amount != "max" {
		var err error
		if n, err = ParseUnits(amount, dec); err != nil {
			return nil, err
		}
	}
	if n.BitLen() > 128 { // no coin has this many units
		return nil, errUnread
	}
	if n.Sign() == 0 || n.Cmp(most) > 0 {
		stay := ""
		if keep.Sign() > 0 {
			stay = fmt.Sprintf(" and the %s %s this network keeps in every account", FormatUnits(keep, dec), sym)
		}
		return nil, fmt.Errorf("you can send at most %s %s: your balance less the fee%s", FormatUnits(most, dec), sym, stay)
	}
	return n, nil
}

var errOwn = errors.New("this is your own address")

func badAddr(name string) error { return fmt.Errorf("this is not a valid %s address", name) }

// plainMemo is what the device agrees to show.
func plainMemo(s string, max int) error {
	if len(s) > max {
		return fmt.Errorf("the memo can have at most %d characters", max)
	}
	for _, c := range s {
		if c < 0x20 || c > 0x7e {
			return errors.New("the memo can only have plain English letters, digits and signs")
		}
	}
	return nil
}

// rpcx is JSON-RPC over web, for nodes that take an object as parameters.
func (w *web) rpc(ctx context.Context, out any, method string, params any) error {
	var e struct {
		Result json.RawMessage
		Error  *struct {
			Message string
			Data    json.RawMessage
			Cause   struct{ Name string }
		}
	}
	if err := w.post(ctx, "", map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, &e); err != nil {
		return err
	}
	if e.Error != nil {
		if e.Error.Cause.Name != "" {
			return vague(e.Error.Cause.Name, errors.New(e.Error.Cause.Name))
		}
		return vague(e.Error.Message, fmt.Errorf("the %s network refused: %.160s %.160s", w.Name, e.Error.Message, e.Error.Data))
	}
	if json.Unmarshal(e.Result, out) != nil {
		return w.unread()
	}
	return nil
}
