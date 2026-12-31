package wallet

import (
	"context"
	"errors"
	"testing"
	"time"

	"coldvault/app/internal/device"
)

// Pairs with the real device application, then pays without a cable.
func TestBluetooth(t *testing.T) {
	const addr, air = "127.0.0.1:47985", "127.0.0.1:47984"
	p := newPerson(t, t.TempDir(), addr)
	defer p.port.Unplug()
	p.create("13571357")
	n := &node{chainID: "0xaa36a7"}
	s := service(t, addr, n)
	cable := true
	dial := s.Dial
	s.Dial = func() (*device.Device, error) {
		if !cable {
			return nil, errors.New("no cable")
		}
		return dial()
	}
	s.DialAir = func(p *device.Pairing) (*device.Device, error) { return device.OpenPairedAt(p, air, time.Second) }
	s.PairAir = func(d string, f func(string) <-chan bool) (*device.Device, *device.Pairing, error) {
		return device.PairAt(d, air, time.Second, f)
	}
	until(t, "wallet", func() bool { return len(s.State().Assets) == 4 })
	me := s.State().Assets[0].Address
	stage := func(want string) func() bool {
		return func() bool { x := s.State().Pairing; return x != nil && x.Stage == want }
	}

	// Bluetooth is off: nobody answers
	if err := s.Pair(); err != nil {
		t.Fatal(err)
	}
	until(t, "refusal", stage("failed"))
	s.PairClosed()

	menu := func(k int) {
		p.want("ColdVault")
		p.press(right)
		p.press(right)
		p.press(ok)
		p.want("Bluetooth")
		for ; k > 0; k-- {
			p.press(right)
		}
		p.press(ok)
	}
	menu(1)
	p.want("Pair an app")
	time.Sleep(200 * time.Millisecond)
	s.Pair()
	until(t, "code", stage("code"))
	p.want("Same code?")
	if got, want := p.text(92, 5), s.State().Pairing.Code; got != want || len(got) != 6 {
		t.Fatalf("device shows %q, app shows %q", got, want)
	}
	p.hold(ok, 1700)
	p.want("Paired")
	time.Sleep(500 * time.Millisecond)
	if x := s.State(); x.Pairing.Stage != "code" || x.Paired {
		t.Fatalf("paired on the word of the device alone: %+v", x.Pairing)
	}
	code := s.State().Pairing.Code
	if s.PairAnswer("000000x", true) == nil {
		t.Fatal("an answer about another code was taken")
	}
	if err := s.PairAnswer(code, true); err != nil {
		t.Fatal(err)
	}
	until(t, "pairing", stage("done"))
	p.want("Paired")
	p.press(ok)
	cable = false
	until(t, "wallet by radio", func() bool {
		x := s.State()
		return x.Wireless && len(x.Assets) == 4 && x.Assets[0].Address == me && x.Assets[0].Balance != ""
	})

	q, err := s.Prepare(context.Background(), "eth", "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "", "0.25")
	if err != nil {
		t.Fatal(err)
	}
	tx, res := q.eth, make(chan error, 1)
	go func() { _, err := s.Send(context.Background(), q.ID); res <- err }()
	p.want("Review")
	for i := 0; i < 3; i++ {
		p.press(right)
	}
	p.hold(ok, 1700)
	if err := <-res; err != nil {
		t.Fatal(err)
	}
	if got := recoverSender(t, n.sent[0], tx); got != me {
		t.Fatal("signed by ", got)
	}
	p.want("Signed")
	p.press(ok)

	// Off and on again: reconnects by itself, without pairing
	p.hold(right, 2200)
	until(t, "switching off", func() bool { return !s.State().Connected })
	p.hold(right, 2200)
	p.want("Enter PIN")
	p.pin("13571357")
	menu(0)
	until(t, "reconnection", func() bool { x := s.State(); return x.Wireless && len(x.Assets) == 4 })

	// Forgotten on the device: this computer is locked out
	p.press(right)
	p.press(right)
	p.press(ok)
	p.want("Forget all?")
	p.hold(ok, 1700)
	until(t, "disconnection", func() bool { return !s.State().Connected })
	time.Sleep(2500 * time.Millisecond)
	if s.State().Connected {
		t.Fatal("a forgotten app came back")
	}
}
