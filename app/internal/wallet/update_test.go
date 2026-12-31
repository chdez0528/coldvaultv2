package wallet

import (
	"context"
	"os"
	"testing"
	"time"

	"coldvault/app/internal/device"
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
