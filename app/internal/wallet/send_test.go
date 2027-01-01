package wallet

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"coldvault/app/internal/chain"
	"coldvault/app/internal/device"
)

func TestLostAnswer(t *testing.T) {
	dir, ctx := t.TempDir(), context.Background()
	s := New(dir)
	var answer error
	stored := func() []Entry { return New(dir).entries }
	pay := func(id string) *signed {
		return &signed{id: id, chain: "eth", entry: Entry{Time: time.Now(), Net: "mainnet", Coin: "eth", Hash: id, Status: "pending", Amount: "1", Symbol: "ETH", To: "x"},
			send: func(context.Context) (string, error) {
				if l := stored(); len(l) == 0 || l[len(l)-1].Hash != id { // the app may be closed right now
					t.Errorf("%s was sent before it was written down", id)
				}
				return id, answer
			}}
	}
	// Refused, or it never left: no payment, no entry.
	answer = errors.New("insufficient funds")
	if _, err := s.handOver(ctx, pay("a")); err == nil || len(stored()) != 0 {
		t.Fatal(err, stored())
	}
	// Lost: it stays, and can be repeated.
	answer = &chain.Unclear{Err: errors.New("timeout")}
	e, err := s.handOver(ctx, pay("b"))
	if err != nil || !e.Unsure || !e.Again || len(stored()) != 1 || !stored()[0].Unsure {
		t.Fatal(e, err, stored())
	}
	// A refusal of the second one proves nothing about the first.
	answer = errors.New("nonce too low")
	if _, err = s.SendAgain(ctx, "b"); err == nil || len(stored()) != 1 {
		t.Fatal(err, stored())
	}
	answer = nil
	if e, err = s.SendAgain(ctx, "b"); err != nil || e.Unsure || e.Again || len(stored()) != 1 || stored()[0].Unsure {
		t.Fatal(e, err, stored())
	}
	if _, err = s.SendAgain(ctx, "b"); err == nil {
		t.Fatal("nothing was unsure any more")
	}
}

func TestStepSurvives(t *testing.T) {
	s := New(t.TempDir())
	s.step(func() { panic("nonsense") })
	if err := safely(func() error { var m map[string]int; m["x"] = 1; return nil }); err == nil {
		t.Fatal("no error")
	}
}

func TestPairingIsForgottenWhenUnreadable(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "bluetooth.json"), []byte(`{"sealed":"AAAA"}`), 0o600)
	if device.LoadPairing(dir).Known() {
		t.Fatal("made a pairing out of nothing")
	}
}
