package wallet

import "errors"

// PairState: search, code, done or failed.
type PairState struct {
	Stage string `json:"stage"`
	Code  string `json:"code,omitempty"`
	Error string `json:"error,omitempty"`
}

func (p *PairState) running() bool { return p.Stage == "search" || p.Stage == "code" }

// Pair looks for a device by Bluetooth. The person compares the code on both
// screens and answers on the device.
func (s *Service) Pair() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pairing != nil && s.pairing.running() {
		return errors.New("pairing is already running")
	}
	s.pairing = &PairState{Stage: "search"}
	set := func(p *PairState) { s.mu.Lock(); s.pairing = p; s.mu.Unlock() }
	go func() {
		d, p, err := s.PairAir(s.dir, func(c string) { set(&PairState{Stage: "code", Code: c}) })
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
