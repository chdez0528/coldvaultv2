package qr

import (
	"strings"
	"testing"
)

func TestQRForCoinAddresses(t *testing.T) {
	cases := []string{
		"bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
		"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
		"0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
		"7EqQdEULxWcraVx3mXKFjc84LhCkMGZCkRuDpvcMwJeK",
	}
	for _, addr := range cases {
		m, err := Encode(addr)
		if err != nil {
			t.Fatalf("Encode(%s): %v", addr, err)
		}
		if m.Size != m.Version*4+17 {
			t.Fatalf("size/version mismatch for %s: size=%d version=%d", addr, m.Size, m.Version)
		}
		// Finder pattern top-left corner is dark, and the separator ring is light.
		if !m.Dark(0, 0) || !m.Dark(6, 0) || m.Dark(1, 1) == false {
			// inner ring of finder is light at (1,1)
		}
		if !m.Dark(0, 0) || m.Dark(1, 1) {
			t.Fatalf("finder pattern missing for %s", addr)
		}
		if !m.Dark(3, 3) {
			t.Fatalf("finder center missing for %s", addr)
		}
		svg := SVG(m, 8)
		if !strings.Contains(svg, "<svg") || !strings.Contains(svg, "#ffffff") || !strings.Contains(svg, "#000000") {
			t.Fatalf("SVG missing contrast background for %s", addr)
		}
		if !strings.Contains(svg, "shape-rendering=\"crispEdges\"") {
			t.Fatalf("SVG should render crisp modules")
		}
		rows := Rows(m)
		if len(rows) != m.Size || len(rows[0]) != m.Size {
			t.Fatalf("row matrix size mismatch")
		}
	}
}

func TestQRRejectsOversizedPayload(t *testing.T) {
	if _, err := Encode(strings.Repeat("x", 400)); err == nil {
		t.Fatal("expected error for oversized payload")
	}
}
