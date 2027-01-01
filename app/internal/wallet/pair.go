package wallet

import (
	"errors"

	"coldvault/app/internal/device"
)

// PairState: search, code, done or failed.
type PairState struct {
	Stage string `json:"stage"`
	Code  string `json:"code,omitempty"`
	Same  bool   `json:"same,omitempty"` // the person said here that the codes match
	Error string `json:"error,omitempty"`
	said  chan bool
}

func (p *PairState) running() bool { return p.Stage == "search" || p.Stage == "code" }

// Pair looks for a device by Bluetooth. The person compares the code on both
// screens and answers on both: see PairAnswer.
func (s *Service) Pair() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pairing != nil && s.pairing.running() {
		return errors.New("pairing is already running")
	}
	s.pairing = &PairState{Stage: "search"}
	set := func(p *PairState) { s.mu.Lock(); s.pairing = p; s.mu.Unlock() }
	go func() {
		var d *device.Device
		var p *device.Pairing
		err := safely(func() (err error) {
			d, p, err = s.PairAir(s.dir, func(c string) <-chan bool {
				said := make(chan bool, 2) // same, then perhaps stop
				set(&PairState{Stage: "code", Code: c, said: said})
				return said
			})
			return err
		})
		if err != nil {
			set(&PairState{Stage: "failed", Error: err.Error()})
			return
		}
		s.drop("")
		s.mu.Lock()
		s.dev, s.paired, s.pairing = d, p, &PairState{Stage: "done"}
		s.mu.Unlock()
	}()
	return nil
}

// PairAnswer passes on what the person said about the code on this screen. Until
// they say that it matches, a device is not trusted, whatever it answers itself.
func (s *Service) PairAnswer(code string, same bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.pairing
	if p == nil || p.Stage != "code" || p.Code != code {
		return errors.New("this code is out of date. Start pairing again")
	}
	if p.Same && same {
		return nil
	}
	select {
	case p.said <- same:
	default: // already stopping
	}
	s.pairing = &PairState{Stage: "code", Code: code, Same: same, said: p.said}
	return nil
}

func (s *Service) PairClosed() {
	s.mu.Lock()
	if s.pairing != nil && !s.pairing.running() {
		s.pairing = nil
	}
	s.mu.Unlock()
}

// Unpair forgets the device here. It must be forgotten on the device too.
func (s *Service) Unpair() {
	s.mu.Lock()
	air := s.dev != nil && s.dev.Wireless()
	s.paired.Forget()
	s.mu.Unlock()
	if air {
		s.drop("")
	}
}
