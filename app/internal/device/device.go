// Package device talks to a ColdVault over USB, or to the simulator.
package device

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"coldvault/app/internal/simdev"
	"coldvault/app/internal/slh"
	"coldvault/app/internal/wire"
)

const (
	ETH  = 2
	SOL  = 3
	BTC  = 1
	TBTC = 4
	XRP  = 5
	LTC  = 6
	XLM  = 7
	TRX  = 8
	SPL  = 9 // tokens on Solana
	DOGE = 10
	BCH  = 11
	ATOM = 12
	NEAR = 13
	APT  = 14
	ALGO = 15
	SUI  = 16
	FIL  = 17
	XTZ  = 18
	HBAR = 19
	DOT  = 20
	TON  = 21
	ADA  = 22
	ZEC  = 23
	KAS  = 24
	H    = 0x80000000
)

var ErrTimeout = errors.New("the device did not answer")

// Refused is an answer from the device that says no.
type Refused struct {
	Code int8
	Msg  string
}

func (r *Refused) Error() string { return r.Msg }

type link interface {
	Send(wire.Packet) error
	Recv() (wire.Packet, error)
	Close() error
}

type tcpLink struct{ net.Conn }

func (t tcpLink) Send(p wire.Packet) error { _, err := t.Write(p[:]); return err }
func (t tcpLink) Recv() (p wire.Packet, err error) {
	_, err = io.ReadFull(t, p[:])
	return
}

type Status struct {
	Simulated   bool   `json:"simulated"`
	Initialized bool   `json:"initialized"`
	Unlocked    bool   `json:"unlocked"`
	Busy        bool   `json:"busy"`
	Firmware    string `json:"firmware"`
	Updater     bool   `json:"updater"` // showing the update screen
	ID          string `json:"id"`
}

type Device struct {
	l    link
	use  sync.Mutex // one exchange at a time
	wr   sync.Mutex
	msgs chan wire.Msg
	dead chan struct{}
	once sync.Once
	sec  *channel // set when connected by Bluetooth
	sim  bool     // reached through a local port: it must be the simulator
}

// ErrNotSimulator: a local port only ever leads to the simulator, never to a
// real device, so an answer that claims otherwise is refused.
var ErrNotSimulator = errors.New("a program on this computer answered in place of a ColdVault. Close other programs, then connect your device by USB")

// OpenUSB opens a real device only.
func OpenUSB() (*Device, error) {
	l, err := openUSB()
	if err != nil {
		return nil, err
	}
	return start(l), nil
}

// OpenBoard connects to the emulated board of tests/board, which runs the real
// firmware. For tests only: nothing in the apps may call it.
func OpenBoard(addr string) (*Device, error) {
	c, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
	if err != nil {
		return nil, err
	}
	d := newDevice(tcpLink{c}, nil)
	d.sim = false
	d.listen()
	return d, nil
}

// Open prefers a real device and falls back to a running simulator.
func Open(simAddr string) (*Device, error) {
	if l, err := openUSB(); err == nil {
		return start(l), nil
	}
	c, err := net.DialTimeout("tcp", simAddr, 300*time.Millisecond)
	if err != nil {
		return nil, errors.New("no device")
	}
	return start(tcpLink{c}), nil
}

func OpenDefault() (*Device, error) { return Open(simdev.Addr) }

func start(l link) *Device { return startWith(l, nil) }
func startWith(l link, sec *channel) *Device {
	d := newDevice(l, sec)
	d.listen()
	return d
}
func newDevice(l link, sec *channel) *Device {
	_, local := l.(tcpLink)
	return &Device{sec: sec, sim: local, l: l, msgs: make(chan wire.Msg, 16), dead: make(chan struct{})}
}
func (d *Device) listen() {
	l, sec := d.l, d.sec
	go func() {
		var r wire.Reader
		for {
			p, err := l.Recv()
			if err != nil {
				d.Close()
				return
			}
			if m, err := r.Feed(p); err == nil && m != nil {
				if sec != nil {
					if m, err = sec.open(*m); err != nil {
						d.Close()
						return
					}
				}
				select {
				case d.msgs <- *m:
				case <-d.dead:
					return
				}
			}
		}
	}()
}

func (d *Device) Close() { d.once.Do(func() { close(d.dead); d.l.Close() }) }
func (d *Device) Dead() bool {
	select {
	case <-d.dead:
		return true
	default:
		return false
	}
}

// Wireless tells whether this connection is by Bluetooth.
func (d *Device) Wireless() bool { return d.sec != nil }

func (d *Device) send(m wire.Msg) error {
	d.wr.Lock()
	defer d.wr.Unlock()
	if d.sec != nil {
		m = d.sec.seal(m)
	}
	pk, err := wire.Encode(m)
	if err != nil {
		return err
	}
	for _, p := range pk {
		if err := d.l.Send(p); err != nil {
			d.Close()
			return errors.New("the device was disconnected")
		}
	}
	return nil
}

func (d *Device) exchange(m wire.Msg, wait time.Duration) ([]byte, error) {
	for len(d.msgs) > 0 {
		<-d.msgs
	}
	if err := d.send(m); err != nil {
		return nil, err
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	for {
		select {
		case r := <-d.msgs:
			if r.Cmd == m.Cmd|wire.Reply {
				return r.Data, nil
			}
			if r.Cmd == wire.Error && len(r.Data) > 0 {
				return nil, &Refused{int8(r.Data[0]), string(r.Data[1:])}
			}
		case <-d.dead:
			return nil, errors.New("the device was disconnected")
		case <-t.C:
			return nil, ErrTimeout
		}
	}
}

func (d *Device) do(m wire.Msg, wait time.Duration) ([]byte, error) {
	d.use.Lock()
	defer d.use.Unlock()
	return d.exchange(m, wait)
}

// Status returns ok=false without error while the device is busy with a request.
func (d *Device) Status() (s Status, ok bool, err error) {
	if !d.use.TryLock() {
		return s, false, nil
	}
	defer d.use.Unlock()
	b, err := d.exchange(wire.Msg{Cmd: wire.Ping}, 15*time.Second)
	if err != nil {
		return s, false, err
	}
	if len(b) != 14 || b[0] != 2 {
		return s, false, errors.New("this app does not support the device's firmware version")
	}
	if d.sim && b[1]&1 == 0 {
		d.Close()
		return s, false, ErrNotSimulator
	}
	return Status{Simulated: b[1]&1 != 0, Initialized: b[1]&2 != 0, Unlocked: b[1]&4 != 0, Busy: b[1]&8 != 0, Updater: b[1]&0x80 != 0,
		Firmware: fmt.Sprintf("%d.%d.%d", b[3], b[4], b[5]), ID: hex.EncodeToString(b[6:14])}, true, nil
}

func path(p []uint32) []byte {
	b := []byte{byte(len(p))}
	for _, v := range p {
		b = binary.BigEndian.AppendUint32(b, v)
	}
	return b
}

// Address derives an address. With show, the person confirms it on the device.
func (d *Device) Address(coin uint16, p []uint32, show bool) (string, error) {
	b := binary.BigEndian.AppendUint16(nil, coin)
	wait := 10 * time.Second
	if show {
		b, wait = append(b, 1), 130*time.Second
	} else {
		b = append(b, 0)
	}
	r, err := d.do(wire.Msg{Cmd: wire.Address, Data: append(b, path(p)...)}, wait)
	return string(r), err
}

// Sign blocks until the person approves or rejects on the device.
func (d *Device) Sign(coin uint16, p []uint32, raw []byte) ([]byte, error) {
	b := append(binary.BigEndian.AppendUint16(nil, coin), path(p)...)
	return d.do(wire.Msg{Cmd: wire.Sign, Data: append(b, raw...)}, 130*time.Second)
}

// Account returns the public data of the Bitcoin account.
func (d *Device) Account(coin uint16) ([]byte, error) {
	return d.do(wire.Msg{Cmd: wire.Account, Data: binary.BigEndian.AppendUint16(nil, coin)}, 10*time.Second)
}

// Previous proves an input's amount to the device. first starts a new payment.
func (d *Device) Previous(first bool, vout uint32, tx []byte) error {
	d.use.Lock()
	defer d.use.Unlock()
	const part = 1500
	for off := 0; off < len(tx); off += part {
		flags := byte(0)
		if off == 0 {
			flags |= 1
			if first {
				flags |= 4
			}
		}
		end := min(off+part, len(tx))
		if end == len(tx) {
			flags |= 2
		}
		b := append(binary.BigEndian.AppendUint32([]byte{flags}, vout), tx[off:end]...)
		if _, err := d.exchange(wire.Msg{Cmd: wire.Previous, Data: b}, 10*time.Second); err != nil {
			return err
		}
	}
	return nil
}

// Identity asks the device to prove who it is. Each call needs fresh random bytes.
func (d *Device) Identity(nonce []byte) ([]byte, error) {
	return d.do(wire.Msg{Cmd: wire.Identity, Data: nonce}, 10*time.Second)
}

const certPart = 1024 // see cv_app.h

// Certificate reads the maker's SLH-DSA certificate, which is empty (0xFF) before
// the device is certified.
func (d *Device) Certificate() ([]byte, error) {
	var c []byte
	for i := 0; len(c) < slh.Size; i++ {
		b, err := d.do(wire.Msg{Cmd: wire.CertPart, Data: []byte{byte(i)}}, 10*time.Second)
		if err != nil {
			return nil, err
		}
		if len(b) != min(certPart, slh.Size-len(c)) {
			return nil, errors.New("the device sent a damaged certificate")
		}
		c = append(c, b...)
	}
	return c, nil
}

// Certify stores both certificates for good. The device checks them first.
func (d *Device) Certify(cert, slhCert []byte) error {
	for i := 0; i*certPart < len(slhCert); i++ {
		b := append([]byte{byte(i)}, slhCert[i*certPart:min((i+1)*certPart, len(slhCert))]...)
		if _, err := d.do(wire.Msg{Cmd: wire.CertPart, Data: b}, 10*time.Second); err != nil {
			return err
		}
	}
	_, err := d.do(wire.Msg{Cmd: wire.Certify, Data: cert}, 10*time.Second)
	return err
}

func (d *Device) Lock() error {
	_, err := d.do(wire.Msg{Cmd: wire.Lock}, 5*time.Second)
	return err
}

// Cancel withdraws a request that is waiting on the device.
func (d *Device) Cancel() error { return d.send(wire.Msg{Cmd: wire.Cancel}) }
