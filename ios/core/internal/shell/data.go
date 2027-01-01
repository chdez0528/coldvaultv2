package shell

import (
	"os"
	"path/filepath"
)

// DataDir is where a program keeps its files.
func DataDir(name string) string {
	base, err := os.UserConfigDir()
	if err != nil {
		base = "."
	}
	return filepath.Join(base, name)
}
