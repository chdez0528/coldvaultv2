// Package simdev runs the ColdVault device application, compiled to
// WebAssembly from the same C sources as the board firmware.
package simdev

import (
	"context"
	"crypto/rand"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"coldvault/app/internal/wire"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

//go:embed device.wasm
var code []byte

const (
	Addr    = "127.0.0.1:47990"
	AirAddr = "127.0.0.1:47989" // stands in for Bluetooth while the device has it on
)

type Device struct {
	mu     sync.Mutex
	dir    string
	rt     wazero.Runtime
	mod    api.Module
	io, fb uint32
	start  time.Time
	frame  []byte
	seq    uint64
	out    func(wire.Packet)
	air    airPort
	stop   chan struct{}
	err    error
}

func file(dir string, id int32) string { return filepath.Join(dir, fmt.Sprintf("slot%d.bin", id)) }

// Boot powers on a device whose storage lives in dir.
func Boot(dir string, out func(wire.Packet)) (*Device, error) { return boot(dir, "", out) }
func boot(dir, air string, out func(wire.Packet)) (*Device, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	ctx := context.Background()
	d := &Device{air: airPort{addr: air}, dir: dir, rt: wazero.NewRuntime(ctx), start: time.Now(), out: out, stop: make(chan struct{})}
	_, err := d.rt.NewHostModuleBuilder("env").
		NewFunctionBuilder().WithFunc(func(_ context.Context, m api.Module, p, n int32) int32 {
		b := make([]byte, n)
		if _, err := rand.Read(b); err != nil || !m.Memory().Write(uint32(p), b) {
			return -1
		}
		return 0
	}).Export("random").
		NewFunctionBuilder().WithFunc(func(_ context.Context, m api.Module, id, p, max int32) int32 {
		b, err := os.ReadFile(file(dir, id))
		if errors.Is(err, os.ErrNotExist) {
			return -1
		}
		if err != nil || len(b) > int(max) || !m.Memory().Write(uint32(p), b) {
			return -2
		}
		return int32(len(b))
	}).Export("load").
		NewFunctionBuilder().WithFunc(func(_ context.Context, m api.Module, id, p, n int32) int32 {
		b, ok := m.Memory().Read(uint32(p), uint32(n))
		tmp := file(dir, id) + ".tmp"
		if !ok || os.WriteFile(tmp, b, 0o600) != nil || os.Rename(tmp, file(dir, id)) != nil {
			return -1
		}
		return 0
	}).Export("save").
		NewFunctionBuilder().WithFunc(func(_ context.Context, id int32) int32 {
		if err := os.Remove(file(dir, id)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return -1
		}
		return 0
	}).Export("erase").
		NewFunctionBuilder().WithFunc(func(context.Context) int64 {
		return time.Since(d.start).Milliseconds() + 100
	}).Export("now").
		NewFunctionBuilder().WithFunc(func(_ context.Context, m api.Module, p int32) {
		if b, ok := m.Memory().Read(uint32(p), wire.Size); ok {
			d.out(wire.Packet(b))
		}
	}).Export("packet").
		NewFunctionBuilder().WithFunc(func(_ context.Context, on int32) { go d.radio(on != 0) }).Export("radio").
		NewFunctionBuilder().WithFunc(func(_ context.Context, m api.Module, p int32) {
		if b, ok := m.Memory().Read(uint32(p), wire.Size); ok {
			d.air.send(wire.Packet(b))
		}
	}).Export("air").
		NewFunctionBuilder().WithFunc(func(context.Context) { go d.air.drop() }).Export("drop").Instantiate(ctx)
	if err != nil {
		return nil, err
	}
	if d.mod, err = d.rt.Instantiate(ctx, code); err != nil {
		return nil, err
	}
	d.io, d.fb = uint32(d.call("sim_io")), uint32(d.call("sim_fb"))
	if int32(d.call("sim_init")) != 0 || d.err != nil {
		d.rt.Close(ctx)
		return nil, errors.Join(errors.New("the simulated device did not start; its saved data may be damaged"), d.err)
	}
	d.tick()
	go func() {
		t := time.NewTicker(30 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-d.stop:
				return
			case <-t.C:
				d.mu.Lock()
				d.tick()
				d.mu.Unlock()
			}
		}
	}()
	return d, nil
}

func (d *Device) call(name string, a ...uint64) uint64 {
	if d.err != nil {
		return 0
	}
	r, err := d.mod.ExportedFunction(name).Call(context.Background(), a...)
	if err != nil {
		d.err = fmt.Errorf("device crashed in %s: %w", name, err)
		return 0
	}
	if len(r) == 0 {
		return 0
	}
	return r[0]
}

func (d *Device) tick() {
	if d.call("sim_tick") != 0 {
		if b, ok := d.mod.Memory().Read(d.fb, 240*240*2); ok {
			d.frame = append(d.frame[:0], b...)
			d.seq++
		}
	}
}

func (d *Device) Key(k int, down bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	v := uint64(0)
	if down {
		v = 1
	}
	d.call("sim_key", uint64(k), v)
	d.tick()
}

func (d *Device) Packet(p wire.Packet) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.mod.Memory().Write(d.io, p[:])
	d.call("sim_rx")
}

// Frame returns the 240x240 little-endian RGB565 screen and its sequence number.
func (d *Device) Frame() ([]byte, uint64, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]byte(nil), d.frame...), d.seq, d.err
}

func (d *Device) Off() {
	close(d.stop)
	d.radio(false)
	d.mu.Lock()
	defer d.mu.Unlock()
	d.err = errors.New("powered off")
	d.rt.Close(context.Background())
}
