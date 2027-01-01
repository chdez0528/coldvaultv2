package wallet

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"coldvault/app/internal/chain"
	"coldvault/app/internal/device"
)

// signed is a payment the person has approved on the device. Sending it more than
// once still pays once.
type signed struct {
	id, chain, ref string
	send           func(context.Context) (string, error)
	entry          Entry
}

// sign has the device sign the quote. Nothing leaves this app yet.
func (s *Service) sign(ctx context.Context, n *Net, d *device.Device, q *Quote) (*signed, error) {
	p := &signed{}
	var ans []byte
	var err error
	switch {
	case q.alt != nil:
		req, err := q.alt.Request(ctx, q.draft)
		if err != nil {
			return nil, err
		}
		if ans, err = d.Sign(q.alt.Coin, q.alt.Path, req); err != nil {
			return nil, friendly(d, err)
		}
		p.chain, p.ref = q.alt.ID, q.draft.Ref
		p.id, err = q.alt.Client.ID(q.draft, ans)
		p.send = func(ctx context.Context) (string, error) { return q.alt.Send(ctx, q.draft, ans) }
		return p, err
	case q.btc != nil:
		for i, c := range q.btc.In { // the device believes no amount it has not checked
			prev, err := q.btc.Previous(ctx, i)
			if err != nil {
				return nil, err
			}
			if err := d.Previous(i == 0, c.Vout, prev); err != nil {
				return nil, friendly(d, err)
			}
		}
		if ans, err = d.Sign(q.utxo.Coin, q.utxo.Path, q.btc.Request()); err != nil {
			return nil, friendly(d, err)
		}
		p.chain = q.utxo.ID
		p.id, err = q.btc.ID(ans)
		p.send = func(ctx context.Context) (string, error) { return q.btc.Broadcast(ctx, ans) }
	case q.sol != nil:
		msg, err := n.Sol.Message(ctx, q.sol)
		if err != nil {
			return nil, err
		}
		if ans, err = d.Sign(device.SOL, s.solPath, msg); err != nil {
			return nil, friendly(d, err)
		}
		p.id, err = chain.SolID(msg, ans)
		p.send = func(ctx context.Context) (string, error) { return n.Sol.Broadcast(ctx, msg, ans) }
		return p, err
	default:
		if ans, err = d.Sign(device.ETH, s.ethPath, q.eth.Unsigned()); err != nil {
			return nil, friendly(d, err)
		}
		p.chain = q.evm.ID
		p.id, err = q.eth.ID(ans)
		p.send = func(ctx context.Context) (string, error) { return q.evm.Broadcast(ctx, q.eth, ans) }
	}
	return p, err
}

func (s *Service) entry(hash string) int {
	return slices.IndexFunc(s.entries, func(e Entry) bool { return e.Hash == hash })
}

// handOver writes the payment down first and sends it then. An answer that is lost
// on the way, or an app that is closed, must not make a payment look unsent: the
// person would pay a second time.
func (s *Service) handOver(ctx context.Context, p *signed) (*Entry, error) {
	s.mu.Lock()
	first := s.entry(p.id) < 0
	if first {
		p.entry.Unsure = true
		s.entries = append(s.entries, p.entry)
	}
	s.again[p.id] = p
	s.save()
	s.mu.Unlock()

	_, err := p.send(ctx)

	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.poke()
	defer s.save()
	delete(s.next, p.chain)
	i := s.entry(p.id)
	if i < 0 { // never: only this function removes one
		return &p.entry, err
	}
	switch {
	case err == nil:
		s.entries[i].Unsure = false
		delete(s.again, p.id)
	case chain.MaybeSent(err): // stays as it is
	case first: // refused, or it never left: nothing was paid
		s.entries = slices.Delete(s.entries, i, i+1)
		delete(s.again, p.id)
		return nil, err
	default: // the network may refuse the second one because it has the first
		return nil, fmt.Errorf("the network did not take it again. It may have the first one already, so check the explorer. Its answer: %w", err)
	}
	e := s.entries[i]
	e.Again = e.Unsure
	return &e, nil
}

// SendAgain repeats a payment whose fate is unknown: the same one, already signed.
func (s *Service) SendAgain(ctx context.Context, hash string) (*Entry, error) {
	s.mu.Lock()
	p := s.again[hash]
	i := s.entry(hash)
	open := i >= 0 && s.entries[i].Status == "pending"
	s.mu.Unlock()
	if p == nil || !open {
		return nil, errors.New("this payment cannot be sent again from here. See its state on the public explorer")
	}
	return s.handOver(ctx, p)
}
