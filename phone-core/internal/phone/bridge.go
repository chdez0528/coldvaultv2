// Package phone carries Bluetooth between the phone's own system and this app's
// Go code. Everything that passes here is already encrypted: see device/secure.go.
package phone

import (
	"errors"
	"sync"
	"time"

	"azael/core/internal/device"
	"azael/core/internal/wire"
)

// What Host.Open answers.
const (
	OK = iota
	NotFound
	Off
	Denied
	Failed
	NoLocation // Android 11 and older
)

// Host is the phone's side. Open and Send wait until they are done. Every call
// names the connection it is about, so a late answer cannot reach a newer one.
type Host struct {
	Open  func(id int32, search time.Duration) int
	Send  func(id int32, p wire.Packet) bool
	Close func(id int32)
}

type Bridge struct {
	Host Host
	one  sync.Mutex // one search at a time
	mu   sync.Mutex
	last int32
	now  *link
}

type link struct {
	b    *Bridge
	id   int32
	in   chan wire.Packet
	gone chan struct{}
	once sync.Once
}

var errLost = errors.New("the Bluetooth connection was lost")

// Radio is a device.Radio. It looks for the nearest Azael; the device decides who gets in.
func (b *Bridge) Radio(search time.Duration) (device.Link, error) {
	if !b.one.TryLock() {
		return nil, errors.New("already looking for your Azael. Try again in a moment")
	}
	defer b.one.Unlock()
	b.mu.Lock()
	b.last++
	l := &link{b: b, id: b.last, in: make(chan wire.Packet, 64), gone: make(chan struct{})}
	old := b.now
	b.now = l // before Open, so that nothing that arrives early is lost
	b.mu.Unlock()
	if old != nil {
		old.Close()
	}
	r := b.Host.Open(l.id, search)
	if r == OK {
		return l, nil
	}
	l.Close()
	switch r {
	case NotFound:
		return nil, errors.New("no Azael found. Turn on Bluetooth on the device and bring it closer")
	case Off:
		return nil, errors.New("Bluetooth is off. Switch it on in your phone's settings")
	case Denied:
		return nil, errors.New("this app may not use Bluetooth. Allow it in your phone's settings, under Apps, Azael")
	case NoLocation:
		return nil, errors.New("location is off. This version of Android finds Bluetooth devices only with location switched on. Azael does not use your location")
	}
	return nil, errors.New("the Bluetooth connection failed. Try again")
}

func (b *Bridge) current(id int32) *link {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.now == nil || b.now.id != id {
		return nil
	}
	return b.now
}

// Received takes what the device sent. A device that sends faster than the app
// reads is cut off, so the phone's Bluetooth thread never waits here.
func (b *Bridge) Received(id int32, p []byte) {
	l := b.current(id)
	if l == nil || len(p) != wire.Size {
		return
	}
	select {
	case l.in <- wire.Packet(p):
	case <-l.gone:
	default:
		go l.Close()
	}
}

// Lost says that the connection ended.
func (b *Bridge) Lost(id int32) {
	if l := b.current(id); l != nil {
		l.end()
	}
}

func (l *link) Send(p wire.Packet) error {
	select {
	case <-l.gone:
		return errLost
	default:
	}
	if !l.b.Host.Send(l.id, p) {
		return errLost
	}
	return nil
}

func (l *link) Recv() (wire.Packet, error) {
	select {
	case p := <-l.in: // what arrived before the end still counts
		return p, nil
	default:
	}
	select {
	case p := <-l.in:
		return p, nil
	case <-l.gone:
		return wire.Packet{}, errLost
	}
}

func (l *link) end() { l.once.Do(func() { close(l.gone) }) }

func (l *link) Close() error {
	l.once.Do(func() {
		close(l.gone)
		l.b.Host.Close(l.id)
	})
	return nil
}
