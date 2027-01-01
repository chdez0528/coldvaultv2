package chain

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
)

const solFee = 5000

type Sol struct{ rpc }

func NewSol(url string) *Sol { s := &Sol{}; s.URL = url; return s }

func (s *Sol) Balance(ctx context.Context, addr string) (*big.Int, error) {
	var r struct{ Value uint64 }
	err := s.call(ctx, &r, "getBalance", addr, map[string]string{"commitment": "confirmed"})
	return new(big.Int).SetUint64(r.Value), err
}

type SolTx struct {
	From, To [32]byte
	Lamports uint64
}

func (s *Sol) Prepare(ctx context.Context, from, to, amount string) (*SolTx, error) {
	src, err := Key32(from)
	if err != nil {
		return nil, err
	}
	dst, err := Key32(to)
	if err != nil {
		return nil, err
	}
	if src == dst {
		return nil, errors.New("this is your own address")
	}
	bal, err := s.Balance(ctx, from)
	if err != nil {
		return nil, err
	}
	fee := big.NewInt(solFee)
	n := new(big.Int).Sub(bal, fee)
	if amount != "max" {
		if n, err = ParseUnits(amount, 9); err != nil {
			return nil, err
		}
	}
	if n.Sign() <= 0 || new(big.Int).Add(n, fee).Cmp(bal) > 0 {
		return nil, fmt.Errorf("you have %s SOL, which does not cover this amount and the fee", FormatUnits(bal, 9))
	}
	return &SolTx{src, dst, n.Uint64()}, nil
}

// Message builds the bytes to sign with a fresh blockhash, valid for about a minute.
func (s *Sol) Message(ctx context.Context, t *SolTx) ([]byte, error) {
	var r struct{ Value struct{ Blockhash string } }
	if err := s.call(ctx, &r, "getLatestBlockhash", map[string]string{"commitment": "confirmed"}); err != nil {
		return nil, err
	}
	bh, err := Key32(r.Value.Blockhash)
	if err != nil {
		return nil, errors.New("the network node sent an unreadable answer")
	}
	b := []byte{1, 0, 1, 3}
	b = append(append(b, t.From[:]...), t.To[:]...)
	b = append(b, make([]byte, 32)...) // System Program
	b = append(b, bh[:]...)
	b = append(b, 1, 2, 2, 0, 1, 12, 2, 0, 0, 0)
	return binary.LittleEndian.AppendUint64(b, t.Lamports), nil
}

// SolID is the payment's number, known before it is sent: the signature itself.
func SolID(msg, sig []byte) (string, error) {
	if len(sig) != 64 || len(msg) < 36 || !ed25519.Verify(ed25519.PublicKey(msg[4:36]), msg, sig) {
		return "", errSig
	}
	return Base58(sig), nil
}

func (s *Sol) Broadcast(ctx context.Context, msg, sig []byte) (string, error) {
	id, err := SolID(msg, sig)
	if err != nil {
		return "", err
	}
	raw := append(append([]byte{1}, sig...), msg...)
	var h string
	err = s.call(ctx, &h, "sendTransaction", base64.StdEncoding.EncodeToString(raw),
		map[string]string{"encoding": "base64", "preflightCommitment": "confirmed"})
	return sent(id, err)
}

func (s *Sol) Confirmed(ctx context.Context, sig string) (done, ok bool, err error) {
	var r struct {
		Value []*struct {
			Err                any
			ConfirmationStatus string
		}
	}
	err = s.call(ctx, &r, "getSignatureStatuses", []string{sig}, map[string]bool{"searchTransactionHistory": true})
	if err != nil || len(r.Value) == 0 || r.Value[0] == nil {
		return false, false, err
	}
	c := r.Value[0]
	return c.ConfirmationStatus != "processed", c.Err == nil, nil
}

// Airdrop asks a test network for free test SOL.
func (s *Sol) Airdrop(ctx context.Context, addr string) error {
	var h string
	return s.call(ctx, &h, "requestAirdrop", addr, uint64(1_000_000_000))
}
