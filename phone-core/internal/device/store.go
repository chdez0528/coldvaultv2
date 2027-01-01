package device

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// Guard is the system's own protection for what is stored here: a key in the
// iPhone's Keychain or the Android Keystore.
// A file that is copied away is useless without it.
type Guard struct{ Lock, Open func([]byte) ([]byte, error) }

// guard is nil without a phone around this code, as in tests.
var guard *Guard

// Protect must be called before LoadPairing.
func Protect(g *Guard) { guard = g }

type sealed struct {
	Sealed []byte `json:"sealed"`
}

func LoadPairing(dir string) *Pairing {
	p := &Pairing{file: filepath.Join(dir, "bluetooth.json")}
	b, err := os.ReadFile(p.file)
	if err != nil {
		return p
	}
	var s sealed
	plain := json.Unmarshal(b, &s) != nil || s.Sealed == nil
	if !plain {
		if guard == nil {
			return p
		}
		if b, err = guard.Open(s.Sealed); err != nil {
			return p
		}
	}
	if json.Unmarshal(b, p) != nil || len(p.Key) != 32 || len(p.Device) != 32 || len(p.Secret) != 32 {
		p.Key, p.Device, p.Secret = nil, nil, nil
	}
	if plain && p.Key != nil && guard != nil { // from before this protection
		_ = p.store() // if it fails, the old file still works, and the next start tries again
	}
	return p
}

// store writes the pairing, and never in the clear where the system can protect it.
func (p *Pairing) store() error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if guard != nil {
		c, err := guard.Lock(b)
		if err == nil {
			var back []byte
			if back, err = guard.Open(c); err == nil && !bytes.Equal(back, b) {
				err = errors.New("it reads back differently")
			}
		}
		if err != nil {
			return errors.New("the phone could not protect the pairing. Nothing was stored")
		}
		b, _ = json.Marshal(sealed{c})
	}
	if err := os.WriteFile(p.file+".new", b, 0o600); err != nil {
		return err
	}
	return os.Rename(p.file+".new", p.file)
}
