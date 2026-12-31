package wallet

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"coldvault/app/internal/device"
	"coldvault/app/internal/wire"
)

// answer plays a local program that speaks the device's language. flags is the
// status byte: 1 simulated, 2 set up, 4 unlocked.
func answer(t *testing.T, flags byte) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var r wire.Reader
				for {
					var p wire.Packet
					if _, err := io.ReadFull(c, p[:]); err != nil {
						return
					}
					m, _ := r.Feed(p)
					if m == nil {
						continue
					}
					a := wire.Msg{Cmd: m.Cmd | wire.Reply}
					switch m.Cmd {
					case wire.Ping:
						a.Data = append([]byte{2, flags, 0, 1, 3, 0}, bytes.Repeat([]byte{7}, 8)...)
					case wire.Address:
						a.Data = []byte("0x000000000000000000000000000000000000dEaD")
					default:
						a = wire.Msg{Cmd: wire.Error, Data: []byte{255, 'n', 'o'}}
					}
					ps, _ := wire.Encode(a)
					for _, q := range ps {
						c.Write(q[:])
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// A local port may only ever be the simulator, which gets test networks only.
func TestLocalProgramIsNotADevice(t *testing.T) {
	d, err := device.Open(answer(t, 2|4))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := d.Status(); ok || !errors.Is(err, device.ErrNotSimulator) || !d.Dead() {
		t.Fatal("accepted: ", ok, err)
	}

	if d, err = device.OpenBoard(answer(t, 2|4)); err != nil { // the test board is the exception
		t.Fatal(err)
	}
	if st, ok, err := d.Status(); !ok || err != nil || st.Simulated {
		t.Fatal(st, ok, err)
	}
	d.Close()

	s := service(t, answer(t, 2|4), &node{chainID: "0xaa36a7"})
	until(t, "refusal", func() bool { return strings.Contains(s.State().Problem, "in place of a ColdVault") })
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if st := s.State(); st.Connected || st.Device != nil || len(st.Assets) > 0 {
			t.Fatalf("accepted: %+v", st)
		}
	}

	s = service(t, answer(t, 1|2|4), &node{chainID: "0xaa36a7"})
	until(t, "simulator", func() bool { return s.State().Connected })
	if st := s.State(); !st.Test || !st.Device.Simulated {
		t.Fatalf("%+v", st)
	}
}

// Windows libraries must come from the system folder, in our code and in the
// vendored libraries. Refreshing vendor/ would undo the two changes made there.
func TestSystemLibrariesOnly(t *testing.T) {
	for _, dir := range []string{"../../cmd", "..", "../../vendor/github.com", "../../vendor/tinygo.org"} {
		filepath.WalkDir(dir, func(p string, e os.DirEntry, err error) error {
			if err != nil {
				t.Fatal(err)
			}
			if e.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			b, _ := os.ReadFile(p)
			for _, known := range []string{"kernel32.dll", "ws2_32.dll"} { // Windows never looks for these elsewhere
				b = bytes.ReplaceAll(b, []byte(`.NewLazyDLL("`+known+`"`), nil)
			}
			for _, bad := range []string{".NewLazyDLL(", ".LoadDLL(", ".MustLoadDLL(", ".LoadLibrary("} {
				if bytes.Contains(b, []byte(bad)) {
					t.Errorf("%s uses %s", p, strings.Trim(bad, ".("))
				}
			}
			return nil
		})
	}
}
