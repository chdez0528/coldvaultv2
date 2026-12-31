package shell

import (
	"os"
	"path/filepath"
	"strings"
)

// DataDir is where an app keeps its files. The product was called ColdVault
// before: a folder from then is renamed once, so pairings and practice wallets
// survive. If it cannot be renamed, it stays in use under the old name.
func DataDir(name string) string {
	base, err := os.UserConfigDir()
	if err != nil {
		base = "."
	}
	return dataDir(base, name)
}

func dataDir(base, name string) string {
	now, old := filepath.Join(base, name), filepath.Join(base, strings.Replace(name, "Azael", "ColdVault", 1))
	if _, err := os.Stat(now); err == nil {
		return now
	}
	if _, err := os.Stat(old); err == nil && os.Rename(old, now) != nil {
		return old
	}
	return now
}
