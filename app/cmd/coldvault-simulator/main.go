// ColdVault Simulator: the real device application, without the hardware.
package main

import (
	"embed"
	"errors"
	"flag"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"coldvault/app/internal/shell"
	"coldvault/app/internal/simdev"
)

//go:embed ui
var ui embed.FS

func main() {
	addr := flag.String("listen", "127.0.0.1:0", "loopback address for the window")
	flag.Parse()
	base, err := os.UserConfigDir()
	if err != nil {
		base = "."
	}
	port := simdev.NewPort(filepath.Join(base, "ColdVault Simulator"))
	if err := port.Plug(simdev.Addr); err != nil {
		shell.Alert("ColdVault Simulator", err.Error())
		os.Exit(1)
	}
	ok := map[string]bool{"ok": true}
	files, _ := fs.Sub(ui, "ui")
	url, err := shell.Serve(*addr, files, map[string]shell.Handler{
		"POST /api/key": func(r *http.Request) (any, error) {
			b, err := shell.Body[struct {
				Key  int
				Down bool
			}](r)
			d := port.Device()
			if err != nil || d == nil || b.Key < 0 || b.Key > 2 {
				return nil, errors.New("the device is unplugged")
			}
			d.Key(b.Key, b.Down)
			return ok, nil
		},
		"POST /api/unplug": func(*http.Request) (any, error) { port.Unplug(); return ok, nil },
		"POST /api/plug":   func(*http.Request) (any, error) { return ok, port.Plug(simdev.Addr) },
		"POST /api/forget": func(*http.Request) (any, error) {
			if err := port.Forget(); err != nil {
				return nil, err
			}
			return ok, port.Plug(simdev.Addr)
		},
	}, map[string]http.HandlerFunc{
		// Waits up to 10 s for a screen newer than ?after.
		"GET /api/frame": func(w http.ResponseWriter, r *http.Request) {
			after, _ := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
			for i := 0; i < 500; i++ {
				d := port.Device()
				if d == nil {
					w.Header().Set("X-Off", "1")
					break
				}
				f, seq, err := d.Frame()
				if err != nil {
					break
				}
				if seq != after && len(f) > 0 {
					w.Header().Set("X-Seq", strconv.FormatUint(seq, 10))
					w.Write(f)
					return
				}
				time.Sleep(20 * time.Millisecond)
			}
			w.WriteHeader(http.StatusNoContent)
		},
	})
	if err != nil {
		shell.Alert("ColdVault Simulator", err.Error())
		os.Exit(1)
	}
	shell.Window("ColdVault Simulator", url, 520, 760)
	port.Unplug()
}
