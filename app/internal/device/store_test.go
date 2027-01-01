package device

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestStore(t *testing.T) {
	defer func() { guard = nil }()
	flip := func(b []byte) ([]byte, error) {
		b = bytes.Clone(b)
		for i := range b {
			b[i] ^= 0x55
		}
		return b, nil
	}
	good := &Guard{flip, flip}
	dir := t.TempDir()
	f := filepath.Join(dir, "bluetooth.json")
	key := bytes.Repeat([]byte{7}, 32)
	old, _ := json.Marshal(Pairing{Key: key, Device: key, Secret: key})
	clear := func() bool { b, _ := os.ReadFile(f); return bytes.Contains(b, old[:40]) }

	// A phone that cannot protect it keeps the old file, and stores no new one.
	os.WriteFile(f, old, 0o600)
	guard = &Guard{func([]byte) ([]byte, error) { return nil, errors.New("no") }, flip}
	if p := LoadPairing(dir); !p.Known() || !clear() {
		t.Fatal("the old pairing was lost")
	} else if p.store() == nil {
		t.Fatal("stored without protection")
	}
	// The old file is moved into the protected form at the next start.
	guard = good
	if !LoadPairing(dir).Known() || clear() {
		t.Fatal("still in the clear")
	}
	if p := LoadPairing(dir); !p.Known() || !bytes.Equal(p.Key, key) || !bytes.Equal(p.Secret, key) {
		t.Fatal("does not come back")
	}
	// Copied to another phone it opens nothing.
	guard = &Guard{flip, func([]byte) ([]byte, error) { return nil, errors.New("another key") }}
	if LoadPairing(dir).Known() {
		t.Fatal("opened elsewhere")
	}
}
