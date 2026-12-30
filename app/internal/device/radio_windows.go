//go:build windows

package device

import (
	"errors"
	"sync"
	"time"

	"coldvault/app/internal/wire"

	"tinygo.org/x/bluetooth"
)

// Bluetooth through Windows. Not yet tested against a real board.
type airLink struct {
	d    bluetooth.Device
	w    bluetooth.DeviceCharacteristic
	in   chan wire.Packet
	gone chan struct{}
	once sync.Once
}

var adapterOnce sync.Once
var adapterErr error

func uuid(n string) bluetooth.UUID {
	u, err := bluetooth.ParseUUID("7f1c000" + n + "-9a35-4c0e-8d0c-c01dc01dc01d")
	if err != nil {
		panic(err)
	}
	return u
}

// openRadio finds the nearest ColdVault that is visible. The device decides who gets in.
func openRadio(search time.Duration) (link, error) {
	a := bluetooth.DefaultAdapter
	adapterOnce.Do(func() { adapterErr = a.Enable() })
	if adapterErr != nil {
		return nil, errors.New("this computer has no usable Bluetooth, or it is switched off")
	}
	service := uuid("1")
	found := make(chan bluetooth.Address, 1)
	stop := time.AfterFunc(search, func() { a.StopScan() })
	err := a.Scan(func(a *bluetooth.Adapter, r bluetooth.ScanResult) {
		if r.HasServiceUUID(service) {
			select {
			case found <- r.Address:
			default:
			}
			a.StopScan()
		}
	})
	stop.Stop()
	if err != nil {
		return nil, errors.New("Bluetooth search failed. Check that Bluetooth is on")
	}
	select {
	case addr := <-found:
		return connectRadio(a, addr, service)
	default:
		return nil, errors.New("no ColdVault found. Turn on Bluetooth on the device and bring it closer")
	}
}

func connectRadio(a *bluetooth.Adapter, addr bluetooth.Address, service bluetooth.UUID) (link, error) {
	bad := errors.New("the Bluetooth connection failed. Try again")
	d, err := a.Connect(addr, bluetooth.ConnectionParams{})
	if err != nil {
		return nil, bad
	}
	l := &airLink{d: d, in: make(chan wire.Packet, 64), gone: make(chan struct{})}
	s, err := d.DiscoverServices([]bluetooth.UUID{service})
	if err != nil || len(s) != 1 {
		l.Close()
		return nil, bad
	}
	c, err := s[0].DiscoverCharacteristics([]bluetooth.UUID{uuid("2"), uuid("3")})
	if err != nil || len(c) != 2 {
		l.Close()
		return nil, bad
	}
	l.w = c[0]
	if err := c[1].EnableNotifications(func(b []byte) {
		if len(b) != wire.Size {
			return
		}
		select {
		case l.in <- wire.Packet(b):
		case <-l.gone:
		}
	}); err != nil {
		l.Close()
		return nil, bad
	}
	return l, nil
}

func (l *airLink) Send(p wire.Packet) error {
	_, err := l.w.Write(p[:]) // with response: Windows reports a lost connection here
	return err
}
func (l *airLink) Recv() (wire.Packet, error) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case p := <-l.in:
			return p, nil
		case <-l.gone:
			return wire.Packet{}, errors.New("closed")
		case <-t.C:
			if up, err := l.d.Connected(); err == nil && !up {
				return wire.Packet{}, errors.New("the Bluetooth connection was lost")
			}
		}
	}
}
func (l *airLink) Close() error {
	l.once.Do(func() { close(l.gone); l.d.Disconnect() })
	return nil
}
