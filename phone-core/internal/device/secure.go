package device

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"azael/core/internal/wire"
)

// The encrypted channel over Bluetooth, as the Azael's firmware has it. Nothing is
// ever sent or accepted in the clear. The firmware was written under an older
// product name. That name is part of the texts hashed here, and never shown:
// changing one letter means that no device can pair.
type channel struct {
	in, out cipher.AEAD
	rx, tx  uint64
	mu      sync.Mutex
}

var errAir = errors.New("the Bluetooth connection was refused or lost")

func (c *channel) seal(m wire.Msg) wire.Msg {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := binary.BigEndian.AppendUint64(nil, c.tx)
	c.tx++
	p := append(binary.BigEndian.AppendUint16(nil, m.Cmd), m.Data...)
	return wire.Msg{Cmd: wire.Air, Data: c.out.Seal(n, append(make([]byte, 4), n...), p, nil)}
}
func (c *channel) open(m wire.Msg) (*wire.Msg, error) {
	if m.Cmd != wire.Air|wire.Reply || len(m.Data) < 26 || binary.BigEndian.Uint64(m.Data) != c.rx {
		return nil, errAir
	}
	p, err := c.in.Open(nil, append(make([]byte, 4), m.Data[:8]...), m.Data[8:], nil)
	if err != nil {
		return nil, errAir
	}
	c.rx++
	return &wire.Msg{Cmd: binary.BigEndian.Uint16(p), Data: p[2:]}, nil
}

// Pairing is what this phone remembers of one device: its own key for it and
// the device's. It opens the connection only; it cannot approve anything.
type Pairing struct {
	Key    []byte `json:"key"`
	Device []byte `json:"device"`
	Secret []byte `json:"secret"` // the resume secret; a file without it is from before ML-KEM
	file   string
}

func LoadPairing(dir string) *Pairing {
	p := &Pairing{file: filepath.Join(dir, "bluetooth.json")}
	b, err := os.ReadFile(p.file)
	if err != nil || json.Unmarshal(b, p) != nil || len(p.Key) != 32 || len(p.Device) != 32 || len(p.Secret) != 32 {
		p.Key, p.Device, p.Secret = nil, nil, nil
	}
	return p
}
func (p *Pairing) Known() bool { return p != nil && p.Key != nil }
func (p *Pairing) Forget()     { p.Key, p.Device, p.Secret = nil, nil, nil; os.Remove(p.file) }

func digest(tag string, a ...[]byte) []byte {
	h := sha256.New()
	h.Write([]byte(tag))
	for _, x := range a {
		h.Write(x)
	}
	return h.Sum(nil)
}

const (
	version = 2
	kemKey  = mlkem.EncapsulationKeySize768
	kemCT   = mlkem.CiphertextSize768
)

func hash(b []byte) []byte { h := sha256.Sum256(b); return h[:] }

// derive mixes ML-KEM-768 with three X25519 exchanges, so that both would have to
// be broken. psk is the resume secret, 32 zero bytes while pairing.
func derive(static, eph *ecdh.PrivateKey, kem *mlkem.DecapsulationKey768, ds, de, ct, psk, transcript []byte) (*channel, []byte, error) {
	dsk, err1 := ecdh.X25519().NewPublicKey(ds)
	dek, err2 := ecdh.X25519().NewPublicKey(de)
	if err1 != nil || err2 != nil {
		return nil, nil, errAir
	}
	var ikm []byte
	for _, x := range [][2]any{{eph, dek}, {static, dek}, {eph, dsk}} {
		s, err := x[0].(*ecdh.PrivateKey).ECDH(x[1].(*ecdh.PublicKey))
		if err != nil {
			return nil, nil, errAir
		}
		ikm = append(ikm, s...)
	}
	s, err := kem.Decapsulate(ct) // a wrong ciphertext gives another secret, and the proof fails
	if err != nil {
		return nil, nil, errAir
	}
	ikm = append(append(ikm, s...), psk...)
	k, err := hkdf.Key(sha256.New, ikm, transcript, "ColdVault radio v2", 96)
	if err != nil {
		return nil, nil, err
	}
	gcm := func(k []byte) cipher.AEAD {
		b, _ := aes.NewCipher(k)
		g, _ := cipher.NewGCM(b)
		return g
	}
	return &channel{out: gcm(k[:32]), in: gcm(k[32:64])}, k[64:], nil
}

// hand exchanges one message in the clear while the channel is being set up.
func hand(l link, m wire.Msg) error {
	pk, err := wire.Encode(m)
	if err != nil {
		return err
	}
	for _, p := range pk {
		if err := l.Send(p); err != nil {
			return errAir
		}
	}
	return nil
}
func answer(l link, r *wire.Reader, cmd uint16, size int, wait time.Duration) ([]byte, error) {
	t := time.AfterFunc(wait, func() { l.Close() })
	defer t.Stop()
	for {
		p, err := l.Recv()
		if err != nil {
			return nil, errAir
		}
		if m, err := r.Feed(p); err != nil {
			return nil, errAir
		} else if m != nil {
			if m.Cmd != cmd|wire.Reply || len(m.Data) != size {
				return nil, errAir
			}
			return m.Data, nil
		}
	}
}

// Link carries 64-byte packets to a device and back. A Radio opens one: it looks
// for an Azael nearby for as long as search. Both are untrusted.
type Link = link
type Radio func(search time.Duration) (Link, error)

// atPort is the simulated radio.
func atPort(simAddr string) Radio {
	return func(time.Duration) (Link, error) {
		c, err := net.DialTimeout("tcp", simAddr, 300*time.Millisecond)
		if err != nil {
			return nil, errors.New("no Azael found")
		}
		return tcpLink{c}, nil
	}
}

// OpenPaired connects to the device this phone is paired with.
func OpenPaired(p *Pairing) (*Device, error) { return OpenPairedAt(p, wire.SimAirAddr, 4*time.Second) }
func OpenPairedAt(p *Pairing, simAddr string, search time.Duration) (*Device, error) {
	return OpenPairedBy(p, atPort(simAddr), search)
}

// OpenPairedBy uses this radio only, and never a local port.
func OpenPairedBy(p *Pairing, radio Radio, search time.Duration) (*Device, error) {
	if !p.Known() {
		return nil, errors.New("not paired")
	}
	l, err := radio(search)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*Device, error) { l.Close(); return nil, err }
	static, err := ecdh.X25519().NewPrivateKey(p.Key)
	if err != nil {
		return fail(err)
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return fail(err)
	}
	kem, err := mlkem.GenerateKey768()
	if err != nil {
		return fail(err)
	}
	ek := kem.EncapsulationKey().Bytes()
	as, ae, r := static.PublicKey().Bytes(), eph.PublicKey().Bytes(), &wire.Reader{}
	if err := hand(l, wire.Msg{Cmd: wire.Resume, Data: bytes.Join([][]byte{{version}, as, ae, ek}, nil)}); err != nil {
		return fail(err)
	}
	a, err := answer(l, r, wire.Resume, 32+kemCT+32, 10*time.Second)
	if err != nil {
		return fail(err)
	}
	de, ct := a[:32], a[32:32+kemCT]
	c, proof, err := derive(static, eph, kem, p.Device, de, ct, p.Secret, digest("ColdVault resume keys", as, ae, hash(ek), p.Device, de, hash(ct)))
	if err != nil || !hmac.Equal(proof, a[32+kemCT:]) {
		return fail(errors.New("this is not the Azael you paired with"))
	}
	return startWith(l, c), nil
}

// ErrCodes: the person did not confirm that both screens show the same code.
var ErrCodes = errors.New("the codes were not confirmed as the same, so nothing was saved here. If your Azael says Paired, choose Bluetooth, then Forget all on it")

const pairWait = 130 * time.Second // a little longer than the device waits

// Pair connects to a new device. ask shows the code to compare with the device's
// screen and returns the person's answers: true for the same code, false to stop.
// Nothing is kept until both the person here and the device have said yes.
func Pair(dir string, ask func(code string) <-chan bool) (*Device, *Pairing, error) {
	return PairAt(dir, wire.SimAirAddr, 20*time.Second, ask)
}
func PairAt(dir, simAddr string, search time.Duration, ask func(string) <-chan bool) (*Device, *Pairing, error) {
	return PairBy(dir, atPort(simAddr), search, ask)
}

// PairBy uses this radio only, and never a local port.
func PairBy(dir string, radio Radio, search time.Duration, ask func(string) <-chan bool) (*Device, *Pairing, error) {
	l, err := radio(search)
	if err != nil {
		return nil, nil, err
	}
	fail := func(err error) (*Device, *Pairing, error) { l.Close(); return nil, nil, err }
	static, err1 := ecdh.X25519().GenerateKey(rand.Reader)
	eph, err2 := ecdh.X25519().GenerateKey(rand.Reader)
	kem, err4 := mlkem.GenerateKey768()
	nonce := make([]byte, 32)
	if _, err3 := rand.Read(nonce); err1 != nil || err2 != nil || err3 != nil || err4 != nil {
		return fail(errors.New("no random numbers"))
	}
	as, ae, r := static.PublicKey().Bytes(), eph.PublicKey().Bytes(), &wire.Reader{}
	ek := kem.EncapsulationKey().Bytes()
	if err := hand(l, wire.Msg{Cmd: wire.Pair1, Data: append([]byte{version}, digest("ColdVault pair commit", as, ae, nonce, hash(ek))...)}); err != nil {
		return fail(err)
	}
	a, err := answer(l, r, wire.Pair1, 64, 10*time.Second)
	if err != nil {
		return fail(errors.New("the device refused. On the device, choose Bluetooth, then Pair an app"))
	}
	ds, de := a[:32], a[32:]
	if err := hand(l, wire.Msg{Cmd: wire.Pair2, Data: bytes.Join([][]byte{as, ae, nonce, ek}, nil)}); err != nil {
		return fail(err)
	}
	said := ask(fmt.Sprintf("%06d", binary.BigEndian.Uint32(digest("ColdVault pair code", as, ae, nonce, hash(ek), ds, de))%1000000))
	type reply struct {
		b   []byte
		err error
	}
	var c *channel
	var secret []byte
	device := make(chan reply, 1)
	go func() {
		b, err := answer(l, r, wire.Pair2, kemCT+32+32+16, pairWait)
		device <- reply{b, err}
	}()
	late := time.NewTimer(pairWait)
	defer late.Stop()
	for here, there := false, false; !here || !there; {
		select {
		case same := <-said:
			if !same {
				return fail(ErrCodes)
			}
			here = true
		case x := <-device:
			if x.err != nil {
				return fail(errors.New("the code was not confirmed on the device"))
			}
			ct := x.b[:kemCT]
			ch, proof, err := derive(static, eph, kem, ds, de, ct, make([]byte, 32), digest("ColdVault pair keys", as, ae, nonce, hash(ek), ds, de, hash(ct)))
			if err != nil || !hmac.Equal(proof, x.b[kemCT:kemCT+32]) {
				return fail(errAir)
			}
			if secret, err = ch.in.Open(nil, make([]byte, 12), x.b[kemCT+32:], nil); err != nil {
				return fail(errAir)
			}
			c, ch.rx = ch, 1
			there = true
		case <-late.C:
			return fail(ErrCodes)
		}
	}
	p := &Pairing{Key: static.Bytes(), Device: ds, Secret: secret, file: filepath.Join(dir, "bluetooth.json")}
	d := startWith(l, c)
	if d.sim { // remember nothing about a program that is not the simulator
		if _, _, err := d.Status(); err != nil {
			d.Close()
			return nil, nil, err
		}
	}
	b, _ := json.Marshal(p)
	if err := os.WriteFile(p.file, b, 0o600); err != nil {
		d.Close()
		return nil, nil, err
	}
	return d, p, nil
}

func (p *Pairing) String() string { return hex.EncodeToString(p.Device[:4]) } // never the key
