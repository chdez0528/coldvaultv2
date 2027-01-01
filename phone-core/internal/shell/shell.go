// Package shell serves a UI on loopback and shows it in a native window.
package shell

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/http"
)

type Handler func(r *http.Request) (any, error)

// Serve starts the UI. Every /api call needs the token, which only our own
// window receives, in the URL fragment. The Host check stops DNS rebinding.
func Serve(addr string, ui fs.FS, api map[string]Handler, raw map[string]http.HandlerFunc) (string, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", err
	}
	var t [24]byte
	if _, err := rand.Read(t[:]); err != nil {
		return "", err
	}
	token, host := hex.EncodeToString(t[:]), ln.Addr().String()
	h := handler(ui, api, raw, func(r *http.Request) bool {
		return subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Azael")), []byte(token)) == 1
	})
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != host {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		h.ServeHTTP(w, r)
	}))
	return "http://" + host + "/#" + token, nil
}

// Local answers requests made inside this program, as on a phone. It has no token:
// never connect it to a port.
func Local(ui fs.FS, api map[string]Handler, raw map[string]http.HandlerFunc) http.Handler {
	return handler(ui, api, raw, func(*http.Request) bool { return true })
}

func handler(ui fs.FS, api map[string]Handler, raw map[string]http.HandlerFunc, allowed func(*http.Request) bool) http.Handler {
	files, mux := http.FileServerFS(ui), http.NewServeMux()
	guard := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !allowed(r) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
			h(w, r)
		}
	}
	for p, h := range raw {
		mux.HandleFunc(p, guard(h))
	}
	for p, h := range api {
		mux.HandleFunc(p, guard(func(w http.ResponseWriter, r *http.Request) {
			v, err := answer(h, r)
			w.Header().Set("Content-Type", "application/json")
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				v = map[string]string{"error": err.Error()}
			}
			json.NewEncoder(w).Encode(v)
		}))
	}
	mux.Handle("/", files)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		mux.ServeHTTP(w, r)
	})
}

// answer turns a breakdown, such as one a server's nonsense caused, into an error.
func answer(h Handler, r *http.Request) (v any, err error) {
	defer func() {
		if recover() != nil {
			v, err = nil, errors.New("something this app cannot use came back. Look at your activity before you try again")
		}
	}()
	return h(r)
}

func Body[T any](r *http.Request) (v T, err error) {
	err = json.NewDecoder(r.Body).Decode(&v)
	return
}
