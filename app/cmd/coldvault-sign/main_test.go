package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompare(t *testing.T) {
	d := t.TempDir()
	p := func(n string) string { return filepath.Join(d, n) }
	put := func(n string, b []byte) {
		if err := os.WriteFile(p(n), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	must := func(a ...string) {
		if err := run(a); err != nil {
			t.Fatal(a, err)
		}
	}
	code := bytes.Repeat([]byte("code"), 500)
	put("app", code)
	put("boot", []byte("boot"))
	must("keygen", p("k"), p("k.c"))
	must("sign", p("k"), p("app"), "1.2.3", "1.0.0", p("f"))
	must("pack", p("boot"), p("f"), p("factory"))
	must("compare", p("k.c"), p("f"), p("boot"), p("app"), "1.2.3")
	must("compare", p("k.c"), p("factory"), p("boot"), p("app"), "1.2.3")
	must("check", p("k.c"), p("factory"))

	put("other", append([]byte("X"), code[1:]...))
	put("long", append(bytes.Clone(code), bytes.Repeat([]byte{0xFF}, 16)...))
	f, _ := os.ReadFile(p("f"))
	f[len(f)-1] ^= 1
	put("bad", f)
	for _, c := range []struct{ key, file, boot, app, ver, want string }{
		{"k.c", "f", "boot", "other", "1.2.3", "DIFFERENT: the app"},
		{"k.c", "f", "boot", "long", "1.2.3", "DIFFERENT: the app"},
		{"k.c", "factory", "other", "app", "1.2.3", "DIFFERENT: the bootloader"},
		{"k.c", "f", "boot", "app", "1.2.4", "the file is version 1.2.3"},
		{"k.c", "bad", "boot", "app", "1.2.3", "BAD signature"},
		{"dev", "f", "boot", "app", "1.2.3", "BAD signature"},
		{"k.c", "app", "boot", "app", "1.2.3", "not a ColdVault"},
	} {
		key := c.key
		if key != "dev" {
			key = p(key)
		}
		if err := run([]string{"compare", key, p(c.file), p(c.boot), p(c.app), c.ver}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: got %v", c, err)
		}
	}
}
