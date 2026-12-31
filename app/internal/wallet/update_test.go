package wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"testing"
	"time"

	"coldvault/app/internal/device"
	"coldvault/app/internal/genuine"
)

// Runs the app against the real firmware on the emulated board (tests/board/serve.py).
func TestUpdateRealFirmware(t *testing.T) {
	addr, file := os.Getenv("CV_BOARD"), os.Getenv("CV_FIRMWARE")
	if addr == "" {
		t.Skip("needs tests/board/serve.py")
	}
	img, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	certifyBoard(t, addr)
	s := New(t.TempDir())
	s.Dial = func() (*device.Device, error) { return device.OpenBoard(addr) }
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go s.Run(ctx)
	until := func(what string, f func(State) bool) {
		t.Helper()
		for end := time.Now().Add(6 * time.Minute); ; time.Sleep(100 * time.Millisecond) {
			st := s.State()
			if f(st) {
				return
			}
			if time.Now().After(end) {
				t.Fatalf("no %s: %+v %+v", what, st, st.Update)
			}
		}
	}
	until("wallet", func(st State) bool { return len(st.Assets) > 0 })
	if a := s.State(); a.Device.Firmware != "1.4.0" || a.Assets[0].Address != "0x9858EfFD232B4033E47d90003D41EC34EcaEda94" {
		t.Fatalf("%+v %+v", a.Device, a.Assets[0])
	}
	if err := s.Update(img[:5000]); err == nil {
		t.Fatal("a cut-off file was accepted")
	}
	if err := s.Update(img); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	until("update", func(st State) bool {
		if st.Update != nil {
			seen[st.Update.Stage] = true
			if st.Update.Stage == "failed" {
				t.Fatal(st.Update.Error)
			}
			return st.Update.Stage == "done"
		}
		return false
	})
	if !seen["confirm"] || !seen["sending"] {
		t.Fatal(seen)
	}
	until("same wallet after the update", func(st State) bool {
		return len(st.Assets) > 0 && st.Assets[0].Address == "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
	})
}

// What coldvault-sign certify does, with the public development keys.
func certifyBoard(t *testing.T, addr string) {
	t.Helper()
	d, err := device.OpenBoard(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	n := make([]byte, 32)
	rand.Read(n)
	r, err := d.Identity(n)
	if err != nil {
		t.Fatal(err)
	}
	k, k2 := genuine.DevKey(), genuine.DevKeySLH()
	c, c2, err := genuine.Certify(k, k2, r, n)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Certify(c, c2); err != nil {
		t.Fatal(err)
	}
	if r, err = d.Identity(n); err != nil {
		t.Fatal(err)
	}
	if got, err := d.Certificate(); err != nil || !bytes.Equal(got, c2) {
		t.Fatal("another certificate came back: ", err)
	}
	if st, err := genuine.Check(k.Public().(ed25519.PublicKey), k2.Public(), r, n, d.Certificate); st != "development" {
		t.Fatal(st, err)
	}
}
