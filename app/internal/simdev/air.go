package simdev

import (
	"io"
	"net"
	"sync"

	"coldvault/app/internal/wire"
)

// airPort is the simulated radio: a local port that is open only while the
// device has Bluetooth on. Everything on it is encrypted by the device itself.
type airPort struct {
	mu   sync.Mutex
	addr string
	ln   net.Listener
	conn net.Conn
}

func (a *airPort) send(p wire.Packet) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.conn != nil {
		a.conn.Write(p[:])
	}
}
func (a *airPort) drop() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.conn != nil {
		a.conn.Close()
	}
}

const visible, connected, failed = 3, 4, 6 // cv_radio_t

func (d *Device) radioEvent(s uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.call("sim_radio", s)
	d.tick()
}
func (d *Device) radio(on bool) {
	a := &d.air
	a.mu.Lock()
	if !on || a.addr == "" {
		if a.ln != nil {
			a.ln.Close()
			a.ln = nil
		}
		if a.conn != nil {
			a.conn.Close()
		}
		a.mu.Unlock()
		return
	}
	if a.ln != nil {
		a.mu.Unlock()
		return
	}
	ln, err := net.Listen("tcp", a.addr)
	a.ln = ln
	a.mu.Unlock()
	if err != nil {
		a.ln = nil
		d.radioEvent(failed)
		return
	}
	d.radioEvent(visible)
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		a.mu.Lock()
		a.conn = c
		a.mu.Unlock()
		d.radioEvent(connected)
		for {
			var k wire.Packet
			if _, err := io.ReadFull(c, k[:]); err != nil {
				break
			}
			d.mu.Lock()
			if d.err == nil {
				d.mod.Memory().Write(d.io, k[:])
				d.call("sim_air")
			}
			d.mu.Unlock()
		}
		a.mu.Lock()
		c.Close()
		a.conn = nil
		a.mu.Unlock()
		d.radioEvent(visible)
	}
}
