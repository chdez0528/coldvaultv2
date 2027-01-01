package wallet

import (
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"azael/core/internal/device"
	"azael/core/internal/phone"
	"azael/core/internal/wire"
)

// fakePhone does what ios/Azael/Radio.swift does, with the simulated radio.
func fakePhone(air string) *phone.Bridge {
	b := &phone.Bridge{}
	var mu sync.Mutex
	open := map[int32]net.Conn{}
	get := func(id int32) net.Conn { mu.Lock(); defer mu.Unlock(); return open[id] }
	b.Host = phone.Host{
		Open: func(id int32, _ time.Duration) int {
			c, err := net.Dial("tcp", air)
			if err != nil {
				return phone.NotFound
			}
			mu.Lock()
			open[id] = c
			mu.Unlock()
			go func() {
				for {
					var p wire.Packet
					if _, err := io.ReadFull(c, p[:]); err != nil {
						b.Lost(id)
						return
					}
					b.Received(id, p[:])
				}
			}()
			return phone.OK
		},
		Send: func(id int32, p wire.Packet) bool { _, err := get(id).Write(p[:]); return err == nil },
		Close: func(id int32) {
			if c := get(id); c != nil {
				c.Close()
			}
		},
	}
	return b
}

func TestPhoneBridge(t *testing.T) {
	const addr, air = "127.0.0.1:47975", "127.0.0.1:47974"
	p := newPerson(t, t.TempDir(), addr)
	defer p.port.Unplug()
	p.create("13571357")
	dir, b := t.TempDir(), fakePhone(air)
	yes := func(string) <-chan bool { c := make(chan bool, 1); c <- true; return c }
	if _, _, err := device.PairBy(dir, b.Radio, time.Second, yes); err == nil {
		t.Fatal("connected to a device with Bluetooth off")
	}
	p.want("Azael")
	p.press(right)
	p.press(right)
	p.press(ok)
	p.want("Bluetooth")
	p.press(right)
	p.press(ok)
	p.want("Pair an app")
	time.Sleep(200 * time.Millisecond)
	go func() { p.want("Same code?"); p.hold(ok, 1700) }()
	d, pair, err := device.PairBy(dir, b.Radio, time.Second, yes)
	if err != nil {
		t.Fatal(err)
	}
	if st, _, err := d.Status(); err != nil || !st.Unlocked || !d.Wireless() {
		t.Fatal(st, err)
	}
	// A newer connection replaces the old one, and late news about the old is ignored
	d2, err := device.OpenPairedBy(device.LoadPairing(filepath.Clean(dir)), b.Radio, time.Second)
	if err != nil {
		d.Close()
		time.Sleep(300 * time.Millisecond)
		if d2, err = device.OpenPairedBy(pair, b.Radio, time.Second); err != nil {
			t.Fatal(err)
		}
	}
	if !d.Dead() {
		t.Fatal("the old connection is still in use")
	}
	b.Lost(1)
	if _, _, err := d2.Status(); err != nil {
		t.Fatal(err)
	}
	d2.Close()

	// One app at a time: the device is free for another app once this one is left
	s := New(dir)
	s.Testing.Alts = nil
	s.Dial = func() (*device.Device, error) { return nil, errors.New("no cable") }
	s.DialAir = func(p *device.Pairing) (*device.Device, error) { return device.OpenPairedBy(p, b.Radio, time.Second) }
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go s.Run(ctx)
	on := func() bool { return s.State().Connected }
	until(t, "connection", on)
	s.Leave(false)
	time.Sleep(time.Second)
	if !on() {
		t.Fatal("a short look at another app ended the connection")
	}
	s.Leave(true)
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if on() {
			t.Fatal("still holds the device")
		}
	}
	other, err := device.OpenPairedBy(pair, fakePhone(air).Radio, time.Second)
	if err != nil {
		t.Fatal("another app cannot connect: ", err)
	}
	other.Close()
	s.Return()
	until(t, "connection again", on)
}
