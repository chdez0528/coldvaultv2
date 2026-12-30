package simdev

import (
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"sync"

	"coldvault/app/internal/wire"
)

// Port is the simulated USB port: one device, one host at a time.
type Port struct {
	mu   sync.Mutex
	dir  string
	dev  *Device
	ln   net.Listener
	conn net.Conn
	q    chan wire.Packet
}

func NewPort(dir string) *Port { return &Port{dir: dir} }

func (p *Port) Device() *Device { p.mu.Lock(); defer p.mu.Unlock(); return p.dev }

func (p *Port) Plug(addr string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.dev != nil {
		return nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return errors.New("another ColdVault simulator is already running")
	}
	q := make(chan wire.Packet, 64)
	air := ""
	if h, n, err := net.SplitHostPort(addr); err == nil {
		if i, err := strconv.Atoi(n); err == nil {
			air = net.JoinHostPort(h, strconv.Itoa(i-1))
		}
	}
	dev, err := boot(p.dir, air, func(k wire.Packet) {
		select {
		case q <- k:
		default: // no host is reading
		}
	})
	if err != nil {
		ln.Close()
		return err
	}
	p.dev, p.ln, p.q = dev, ln, q
	go p.serve(ln, dev, q)
	return nil
}

func (p *Port) serve(ln net.Listener, dev *Device, q chan wire.Packet) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		p.mu.Lock()
		if p.ln != ln {
			p.mu.Unlock()
			c.Close()
			return
		}
		p.conn = c
		p.mu.Unlock()
		for len(q) > 0 {
			<-q
		}
		done := make(chan struct{})
		go func() {
			for {
				select {
				case k := <-q:
					if _, err := c.Write(k[:]); err != nil {
						return
					}
				case <-done:
					return
				}
			}
		}()
		for {
			var k wire.Packet
			if _, err := io.ReadFull(c, k[:]); err != nil {
				break
			}
			dev.Packet(k)
		}
		close(done)
		c.Close()
	}
}

func (p *Port) Unplug() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.dev == nil {
		return
	}
	p.ln.Close()
	if p.conn != nil {
		p.conn.Close()
	}
	p.dev.Off()
	p.dev, p.ln, p.conn = nil, nil, nil
}

// Forget deletes the simulated device's storage, as if it were a new unit.
func (p *Port) Forget() error {
	p.Unplug()
	return errors.Join(os.RemoveAll(file(p.dir, 0)), os.RemoveAll(file(p.dir, 1)), os.RemoveAll(file(p.dir, 2)))
}
