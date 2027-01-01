package wallet

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"coldvault/app/internal/device"
)

func (p *Progress) running() bool { return p.Stage != "done" && p.Stage != "failed" }

// Update installs a signed firmware file. The device decides whether the file is
// genuine, and the person confirms on the device.
func (s *Service) Update(img []byte) error {
	v, err := device.ImageVersion(img)
	if err != nil {
		return err
	}
	s.mu.Lock()
	d, st := s.dev, s.st
	older := st != nil && before(v, st.Firmware)
	switch {
	case s.update != nil && s.update.running():
		err = errors.New("an update is already running")
	case d == nil || st == nil:
		err = errors.New("connect your Azael first")
	case d.Wireless():
		err = errors.New("connect the USB cable to update the firmware")
	case st.Simulated:
		err = errors.New("the simulator is updated together with this app")
	case s.waiting != "":
		err = errors.New("finish what the device is asking first")
	default:
		s.update = &Progress{Stage: "ask", Version: v, Older: older}
	}
	s.mu.Unlock()
	if err != nil {
		return err
	}
	note := func(stage string, percent int) {
		s.mu.Lock()
		s.update = &Progress{Stage: stage, Version: v, Percent: percent, Older: older}
		s.mu.Unlock()
	}
	go func() {
		err := s.install(d, st.Updater, img, note)
		s.drop("")
		if err != nil {
			s.mu.Lock()
			s.update = &Progress{Stage: "failed", Version: v, Error: err.Error()}
			s.mu.Unlock()
			return
		}
		note("done", 100)
	}()
	return nil
}

// before compares versions such as 1.4.0. The device says 0.0.0 when it has none.
func before(a, b string) bool {
	var x, y [3]int
	fmt.Sscanf(a, "%d.%d.%d", &x[0], &x[1], &x[2])
	fmt.Sscanf(b, "%d.%d.%d", &y[0], &y[1], &y[2])
	return slices.Compare(x[:], y[:]) < 0
}

func (s *Service) install(d *device.Device, ready bool, img []byte, note func(string, int)) error {
	if !ready {
		if err := d.AskUpdate(); err != nil {
			return err
		}
		for end := time.Now().Add(130 * time.Second); !ready; time.Sleep(400 * time.Millisecond) {
			if time.Now().After(end) {
				return errors.New("the device did not restart for the update. Nothing was changed")
			}
			if d == nil || d.Dead() {
				d, _ = s.Dial()
				continue
			}
			st, ok, err := d.Status()
			if err != nil {
				d.Close()
			}
			ready = err == nil && ok && st.Updater
		}
		s.mu.Lock()
		s.dev = d
		s.mu.Unlock()
	}
	return d.Install(img, note)
}

func (s *Service) ClearUpdate() {
	s.mu.Lock()
	if s.update != nil && !s.update.running() {
		s.update = nil
	}
	s.mu.Unlock()
}
