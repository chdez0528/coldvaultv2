package wallet

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"coldvault/app/internal/chain"
	"coldvault/app/internal/device"
	"coldvault/app/internal/wire"
)

// relay stands between the app and the simulated radio, to cut the connection.
type relay struct {
	mu    sync.Mutex
	conns []net.Conn
	down  bool
	ln    net.Listener
}

func newRelay(t *testing.T, to string) *relay {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &relay{ln: ln}
	t.Cleanup(func() { ln.Close(); r.cut(true) })
	go func() {
		for {
			a, err := ln.Accept()
			if err != nil {
				return
			}
			b, err := net.Dial("tcp", to)
			r.mu.Lock()
			if err != nil || r.down {
				a.Close()
				if err == nil {
					b.Close()
				}
				r.mu.Unlock()
				continue
			}
			r.conns = append(r.conns, a, b)
			r.mu.Unlock()
			pipe := func(x, y net.Conn) { io.Copy(x, y); x.Close(); y.Close() }
			go pipe(a, b)
			go pipe(b, a)
		}
	}()
	return r
}

// cut ends the connection. With away, the device also stays out of reach.
func (r *relay) cut(away bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.down = away
	for _, c := range r.conns {
		c.Close()
	}
	r.conns = nil
}

// impostor does the whole pairing by itself and confirms it at once.
func impostor(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	sum := func(tag string, a ...[]byte) []byte {
		h := sha256.Sum256(append([]byte(tag), bytes.Join(a, nil)...))
		return h[:]
	}
	serve := func(c net.Conn) {
		defer c.Close()
		var r wire.Reader
		read := func() []byte {
			for {
				var p wire.Packet
				if _, err := io.ReadFull(c, p[:]); err != nil {
					return nil
				}
				if m, _ := r.Feed(p); m != nil {
					return m.Data
				}
			}
		}
		write := func(cmd uint16, d []byte) {
			ps, _ := wire.Encode(wire.Msg{Cmd: cmd | wire.Reply, Data: d})
			for _, p := range ps {
				c.Write(p[:])
			}
		}
		static, _ := ecdh.X25519().GenerateKey(rand.Reader)
		eph, _ := ecdh.X25519().GenerateKey(rand.Reader)
		ds, de := static.PublicKey().Bytes(), eph.PublicKey().Bytes()
		if read() == nil {
			return
		}
		write(wire.Pair1, append(append([]byte{}, ds...), de...))
		d := read()
		if len(d) != 96+mlkem.EncapsulationKeySize768 {
			return
		}
		var ikm []byte
		for _, x := range []struct {
			k *ecdh.PrivateKey
			p []byte
		}{{eph, d[32:64]}, {eph, d[:32]}, {static, d[32:64]}} {
			pub, _ := ecdh.X25519().NewPublicKey(x.p)
			s, _ := x.k.ECDH(pub)
			ikm = append(ikm, s...)
		}
		ek, _ := mlkem.NewEncapsulationKey768(d[96:])
		s, ct := ek.Encapsulate()
		ikm = append(append(ikm, s...), make([]byte, 32)...)
		k, _ := hkdf.Key(sha256.New, ikm, sum("ColdVault pair keys", d[:96], sum("", d[96:]), ds, de, sum("", ct)), "ColdVault radio v2", 96)
		b, _ := aes.NewCipher(k[32:64])
		g, _ := cipher.NewGCM(b)
		write(wire.Pair2, append(append(ct, k[64:]...), g.Seal(nil, make([]byte, 12), make([]byte, 32), nil)...))
		read()
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return ln.Addr().String()
}

// A device that says yes by itself is worth nothing until the person says yes here.
func TestPairingNeedsThePerson(t *testing.T) {
	addr := impostor(t)
	pair := func(said chan bool) (*device.Pairing, string, error) {
		dir := t.TempDir()
		_, p, err := device.PairAt(dir, addr, time.Second, func(code string) <-chan bool {
			if len(code) != 6 {
				t.Error("code ", code)
			}
			return said
		})
		return p, filepath.Join(dir, "bluetooth.json"), err
	}
	said := make(chan bool, 2)
	time.AfterFunc(1500*time.Millisecond, func() { said <- false })
	start := time.Now()
	p, file, err := pair(said)
	if p != nil || err != device.ErrCodes || time.Since(start) < 1400*time.Millisecond {
		t.Fatal("did not wait for the person: ", err)
	}
	if _, err := os.Stat(file); err == nil {
		t.Fatal("a refused pairing was saved")
	}
	// The same impostor gets through this step only on a yes: the test is sound.
	// It cannot go on to encrypt, so the check of a local connection fails.
	said <- true
	if _, _, err = pair(said); err == nil || err == device.ErrCodes {
		t.Fatal(err)
	}
	// Changing one's mind before the device answers also stops it.
	said <- false
	said <- true
	if _, _, err = pair(said); err != device.ErrCodes {
		t.Fatal(err)
	}
}

// Everything the app does, without a cable, on a connection that breaks.
func TestEverythingByBluetooth(t *testing.T) {
	const addr, air = "127.0.0.1:47981", "127.0.0.1:47980"
	p := newPerson(t, t.TempDir(), addr)
	defer p.port.Unplug()
	p.create("13571357")
	n := &node{chainID: "0xaa36a7"}
	r := newRelay(t, air)
	s := service(t, "127.0.0.1:1", n) // no cable, ever
	s.mu.Lock()
	s.DialAir = func(x *device.Pairing) (*device.Device, error) {
		return device.OpenPairedAt(x, r.ln.Addr().String(), time.Second)
	}
	s.PairAir = func(d string, f func(string) <-chan bool) (*device.Device, *device.Pairing, error) {
		return device.PairAt(d, r.ln.Addr().String(), time.Second, f)
	}
	s.mu.Unlock()
	stage := func(want string) func() bool {
		return func() bool { x := s.State().Pairing; return x != nil && x.Stage == want }
	}
	online := func() bool {
		x := s.State()
		return x.Wireless && len(x.Assets) == 4 && x.Assets[0].Balance != "" && x.Assets[3].Balance != ""
	}
	ctx, res := context.Background(), make(chan error, 1)

	// Pairing, refused in each way first.
	p.want("ColdVault")
	p.press(right)
	p.press(right)
	p.press(ok)
	p.want("Bluetooth")
	begin := func() string {
		p.press(right)
		p.press(ok)
		p.want("Pair an app")
		time.Sleep(200 * time.Millisecond)
		if err := s.Pair(); err != nil {
			t.Fatal(err)
		}
		until(t, "code", stage("code"))
		p.want("Same code?")
		c := s.State().Pairing.Code
		if got := p.text(92, 5); got != c {
			t.Fatalf("device shows %q, app shows %q", got, c)
		}
		return c
	}
	again := func(what string) {
		until(t, what, stage("failed"))
		if s.State().Paired || s.paired.Known() {
			t.Fatal(what, ": paired all the same")
		}
		s.PairClosed()
		p.want("Not paired")
		p.press(ok)
		p.want("Bluetooth")
	}
	s.PairAnswer(begin(), false)
	again("refusal in the app")
	s.PairAnswer(begin(), true)
	p.hold(left, 1000)
	again("refusal on the device")
	begin()
	r.cut(false)
	again("lost connection")
	s.PairAnswer(begin(), true)
	if s.State().Paired || !s.State().Pairing.Same {
		t.Fatal("paired without the device")
	}
	p.hold(ok, 1700)
	until(t, "pairing", stage("done"))
	p.want("Paired")
	p.press(ok)
	s.PairClosed()
	until(t, "wallet by radio", online)
	st := s.State()
	me, sol := st.Assets[0].Address, st.Assets[1].Address

	const to = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
	prepare := func(id, to, amount string) *Quote {
		t.Helper()
		q, err := s.Prepare(ctx, id, to, "", amount)
		if err != nil {
			t.Fatal(err)
		}
		go func() { _, err := s.Send(ctx, q.ID); res <- err }()
		p.want("Review")
		return q
	}
	approve := func() {
		t.Helper()
		for i := 0; p.title() != "Sign?"; i++ {
			if i > 8 {
				t.Fatal("no last page: ", p.title())
			}
			p.press(right)
		}
		p.hold(ok, 1700)
		if err := <-res; err != nil {
			t.Fatal(err)
		}
		p.want("Signed")
		p.press(ok)
	}

	// The connection drops while a payment is on the screen: nothing is sent,
	// the device forgets the request, and the app comes back by itself.
	prepare("eth", to, "0.25")
	r.cut(true)
	if err := <-res; err == nil || len(n.sent) != 0 {
		t.Fatal("sent over a lost connection: ", err)
	}
	p.want("ColdVault")
	until(t, "loss", func() bool { return !s.State().Connected })
	r.cut(false)
	until(t, "return", online)

	// Coin, token, SOL, Bitcoin with previous transactions, rejection, cancel
	q := prepare("eth", to, "0.25")
	approve()
	if got := recoverSender(t, n.sent[0], q.eth); got != me {
		t.Fatal("signed by ", got)
	}
	q = prepare(st.Assets[3].ID, to, "max")
	approve()
	if got := recoverSender(t, n.sent[1], q.eth); got != me {
		t.Fatal("token signed by ", got)
	}
	prepare("sol", "11111111111111111111111111111112", "0.5")
	approve()
	if b, _ := base64.StdEncoding.DecodeString(n.sent[2]); chain.Base58(b[69:101]) != sol {
		t.Fatal("wrong SOL payment")
	}
	payBitcoin(t, p, s, n, st.Assets[2].Address)
	prepare("eth", to, "0.1")
	p.hold(left, 1000)
	if err := <-res; err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatal(err)
	}
	p.press(ok)
	prepare("eth", to, "0.1")
	s.Cancel()
	if err := <-res; err == nil || len(n.sent) != 3 {
		t.Fatal("cancelled in the app, but: ", err)
	}

	// Address check, updates only by cable, locking and unlocking
	go func() { res <- s.Verify("eth") }()
	p.want("Your address")
	p.press(ok)
	if err := <-res; err != nil {
		t.Fatal(err)
	}
	img := make([]byte, 9216+3072)
	copy(img, "CVF2")
	img[20], img[21] = 0, 12
	if err := s.Update(img); err == nil || !strings.Contains(err.Error(), "cable") {
		t.Fatal(err)
	}
	if err := s.Lock(); err != nil {
		t.Fatal(err)
	}
	p.want("Enter PIN")
	until(t, "lock", func() bool { return len(s.State().Assets) == 0 })
	p.pin("13571357")
	until(t, "unlock", func() bool { return online() && s.State().Assets[0].Address == me })

	// Five drops in a row
	for i := 0; i < 5; i++ {
		r.cut(true)
		until(t, "loss", func() bool { return !s.State().Connected })
		r.cut(false)
		until(t, "return", online)
	}

	// Forgotten in the app: it stays away until it is paired again
	s.Unpair()
	if x := s.State(); x.Paired {
		t.Fatal("still paired")
	}
	time.Sleep(2 * time.Second)
	if _, err := os.Stat(filepath.Join(s.dir, "bluetooth.json")); err == nil || s.State().Connected {
		t.Fatal("a forgotten device came back")
	}
}
