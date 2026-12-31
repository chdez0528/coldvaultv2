package wallet

import (
	"strings"
	"testing"
)

// The app must follow the device into a passphrase wallet and back, never mixing the two.
func TestPassphraseWallet(t *testing.T) {
	const addr = "127.0.0.1:47996"
	p := newPerson(t, t.TempDir(), addr)
	defer p.port.Unplug()
	p.restore(strings.Fields(strings.Repeat("abandon ", 11)+"about"), "13571357")
	s := service(t, addr, &node{chainID: "0xaa36a7"})
	const normal = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
	eth := func() string {
		if a := s.State().Assets; len(a) == 4 {
			return a[0].Address
		}
		return ""
	}
	until(t, "normal wallet", func() bool { return eth() == normal })
	for i := 0; i < 3; i++ {
		p.press(right)
	}
	p.press(ok)
	p.want("Passphrase 0/50")
	until(t, "no addresses while choosing", func() bool { return len(s.State().Assets) == 0 })
	p.press(right) // "b"
	p.press(ok)
	p.want("Passphrase 1/50")
	p.hold(ok, 1700)
	p.want("Is this right?")
	p.hold(ok, 1700)
	p.want("Wallet code")
	p.press(ok)
	p.want("Passphrase wallet")
	until(t, "passphrase wallet", func() bool { return eth() != "" })
	hidden := eth()
	if hidden == normal {
		t.Fatal("still the normal wallet")
	}
	go func() { _ = s.Verify("eth") }()
	p.want("Your address")
	p.press(ok)
	p.want("Passphrase wallet")
	if err := s.Lock(); err != nil {
		t.Fatal(err)
	}
	p.want("Enter PIN")
	p.pin("13571357")
	p.want("ColdVault")
	until(t, "normal wallet again", func() bool { return eth() == normal })
}
