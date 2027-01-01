// Package companion holds the app's pages and what they may ask for.
package companion

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"strings"

	"azael/core/internal/qr"
	"azael/core/internal/shell"
	"azael/core/internal/wallet"
)

//go:embed ui
var ui embed.FS

// Routes returns the pages and the calls they make, for package shell.
func Routes(s *wallet.Service, openLink func(url string) error) (files fs.FS, api map[string]shell.Handler, raw map[string]http.HandlerFunc) {
	type M = map[string]any
	done := func(err error) (any, error) { return M{"ok": err == nil}, err }
	files, _ = fs.Sub(ui, "ui")
	api = map[string]shell.Handler{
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
		"POST /api/unpair":  func(*http.Request) (any, error) { s.Unpair(); return done(nil) },
		"POST /api/lock":    func(*http.Request) (any, error) { return done(s.Lock()) },
		"POST /api/cancel":  func(*http.Request) (any, error) { s.Cancel(); return done(nil) },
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
		"POST /api/scanned": func(r *http.Request) (any, error) {
			b, err := shell.Body[struct{ Asset, Text string }](r)
			if err != nil {
				return nil, err
			}
			return s.Scanned(b.Asset, b.Text)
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
			return done(openLink(fmt.Sprintf(f, b.Hash)))
		},
		"POST /api/faucet": func(*http.Request) (any, error) {
			return done(openLink("https://cloud.google.com/application/web3/faucet/ethereum/sepolia"))
		},
	}
	raw = map[string]http.HandlerFunc{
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
	}
	return
}
