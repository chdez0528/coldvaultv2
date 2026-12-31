package shell

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDataDirKeepsOldFiles(t *testing.T) {
	base := t.TempDir()
	old, now := filepath.Join(base, "ColdVault Simulator"), filepath.Join(base, "Azael Simulator")
	if got := dataDir(base, "Azael Simulator"); got != now {
		t.Fatal("fresh start:", got)
	}
	put := func(dir, s string) {
		os.MkdirAll(dir, 0o700)
		if err := os.WriteFile(filepath.Join(dir, "f"), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put(old, "first")
	for range 2 { // the second start finds the renamed folder
		if got := dataDir(base, "Azael Simulator"); got != now {
			t.Fatal(got)
		}
	}
	put(old, "second") // an old app was opened again: never overwrite the new folder
	dataDir(base, "Azael Simulator")
	if b, _ := os.ReadFile(filepath.Join(now, "f")); string(b) != "first" {
		t.Fatalf("lost the wallet: %q", b)
	}
}
