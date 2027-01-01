// Azael companion app.
package main

import (
	"context"
	"embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"coldvault/app/internal/qr"
	"coldvault/app/internal/shell"
	"coldvault/app/internal/wallet"
)

//go:embed ui
var ui embed.FS

func main() {
	addr := flag.String("listen", "127.0.0.1:0", "loopback address for the window")
	rpc := flag.String("test-rpc", "", "use this node for the test networks")
	flag.Parse()
	s := wallet.New(shell.DataDir("Azael"))
	if *rpc != "" {
		s.Testing.Evm[0].URL, s.Testing.Sol.URL, s.Testing.Btc.URL = *rpc, *rpc, *rpc
		s.Testing.Alts = nil // one node cannot stand in for these
	}
	go s.Run(context.Background())

	type M = map[string]any
	done := func(err error) (any, error) { return M{"ok": err == nil}, err }
	files, _ := fs.Sub(ui, "ui")
	url, err := shell.Serve(*addr, files, map[string]shell.Handler{
		"GET /api/state":       func(*http.Request) (any, error) { return s.State(), nil },
		"POST /api/refresh":    func(*http.Request) (any, error) { s.Refresh(); return done(nil) },
		"POST /api/pair":       func(*http.Request) (any, error) { return done(s.Pair()) },
		"POST /api/pairclosed": func(*http.Request) (any, error) { s.PairClosed(); return done(nil) },
		"POST /api/pairanswer": func(r *http.Request) (any, error) {
			b, err := shell.Body[struct {
				Code string
				Same bool
			}](r)
			if err != nil {
				return nil, err
			}
			return done(s.PairAnswer(b.Code, b.Same))
		},
		"POST /api/unpair": func(*http.Request) (any, error) { s.Unpair(); return done(nil) },
		"POST /api/lock":   func(*http.Request) (any, error) { return done(s.Lock()) },
		"POST /api/cancel": func(*http.Request) (any, error) { s.Cancel(); return done(nil) },
		"POST /api/update": func(r *http.Request) (any, error) {
			img, err := io.ReadAll(r.Body)
			if err != nil {
				return nil, errors.New("this file is too large to be Azael firmware")
			}
			return done(s.Update(img))
		},
		"POST /api/updated": func(*http.Request) (any, error) { s.ClearUpdate(); return done(nil) },
		"POST /api/testsol": func(r *http.Request) (any, error) { return done(s.TestSol(r.Context())) },
		"POST /api/network": func(r *http.Request) (any, error) {
			b, err := shell.Body[struct{ Name string }](r)
			if err != nil {
				return nil, err
			}
			return done(s.SetNetwork(b.Name))
		},
		"POST /api/verify": func(r *http.Request) (any, error) {
			b, err := shell.Body[struct{ Asset string }](r)
			if err != nil {
				return nil, err
			}
			return done(s.Verify(b.Asset))
		},
		"POST /api/prepare": func(r *http.Request) (any, error) {
			b, err := shell.Body[struct{ Asset, To, Memo, Amount string }](r)
			if err != nil {
				return nil, err
			}
			return s.Prepare(r.Context(), b.Asset, strings.TrimSpace(b.To), strings.TrimSpace(b.Memo), strings.TrimSpace(b.Amount))
		},
		// Not tied to the request: closing the window must not lose a signed payment.
		"POST /api/send": func(r *http.Request) (any, error) {
			b, err := shell.Body[struct{ ID string }](r)
			if err != nil {
				return nil, err
			}
			return s.Send(context.Background(), b.ID)
		},
		"POST /api/again": func(r *http.Request) (any, error) {
			b, err := shell.Body[struct{ Hash string }](r)
			if err != nil {
				return nil, err
			}
			return s.SendAgain(context.Background(), b.Hash)
		},
		"POST /api/explorer": func(r *http.Request) (any, error) {
			b, err := shell.Body[struct{ Hash string }](r)
			if err != nil {
				return nil, err
			}
			f, ok := s.Link(b.Hash)
			if !ok {
				return nil, errors.New("unknown transaction")
			}
			return done(shell.OpenLink(fmt.Sprintf(f, b.Hash)))
		},
		"POST /api/faucet": func(*http.Request) (any, error) {
			return done(shell.OpenLink("https://cloud.google.com/application/web3/faucet/ethereum/sepolia"))
		},
		"POST /api/simulator": func(*http.Request) (any, error) {
			me, err := os.Executable()
			if err != nil {
				return nil, err
			}
			name := "Azael Simulator"
			if runtime.GOOS == "windows" {
				name += ".exe"
			}
			if err := exec.Command(filepath.Join(filepath.Dir(me), name)).Start(); err != nil {
				return nil, errors.New("put Azael Simulator in the same folder as this app, then try again")
			}
			return done(nil)
		},
	}, map[string]http.HandlerFunc{
		"POST /api/qr": func(w http.ResponseWriter, r *http.Request) {
			b, err := shell.Body[struct{ Text string }](r)
			if err == nil && len(b.Text) <= 110 {
				if m, e := qr.Encode(b.Text); e == nil {
					w.Header().Set("Content-Type", "image/svg+xml")
					fmt.Fprint(w, qr.SVG(m, 6))
					return
				}
			}
			http.Error(w, "bad request", http.StatusBadRequest)
		},
	})
	if err != nil {
		shell.Alert("Azael", err.Error())
		os.Exit(1)
	}
	shell.Window("Azael", url, 1080, 740)
}
