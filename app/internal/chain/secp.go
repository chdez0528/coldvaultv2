package chain

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"math/big"
)

// secp256k1 for public data only: finding addresses and checking signatures.
// It is not constant-time and must never see a private key.
type point struct{ x, y *big.Int } // x == nil is the point at infinity

func hexInt(s string) *big.Int { n, _ := new(big.Int).SetString(s, 16); return n }

var (
	secP = hexInt("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f")
	secN = hexInt("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
	secG = point{hexInt("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"), hexInt("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8")}
)

func mod(n *big.Int) *big.Int { return n.Mod(n, secP) }
func (a point) add(b point) point {
	if a.x == nil {
		return b
	}
	if b.x == nil {
		return a
	}
	var l *big.Int
	if a.x.Cmp(b.x) == 0 {
		if a.y.Cmp(b.y) != 0 || a.y.Sign() == 0 {
			return point{}
		}
		l = new(big.Int).Mul(big.NewInt(3), new(big.Int).Mul(a.x, a.x))
		l = mod(l.Mul(l, new(big.Int).ModInverse(new(big.Int).Lsh(a.y, 1), secP)))
	} else {
		l = new(big.Int).Sub(b.y, a.y)
		l = mod(l.Mul(l, new(big.Int).ModInverse(mod(new(big.Int).Sub(b.x, a.x)), secP)))
	}
	x := new(big.Int).Mul(l, l)
	x = mod(x.Sub(x, new(big.Int).Add(a.x, b.x)))
	y := new(big.Int).Mul(l, new(big.Int).Sub(a.x, x))
	return point{x, mod(y.Sub(y, a.y))}
}
func (a point) mul(k *big.Int) (r point) {
	for i := k.BitLen() - 1; i >= 0; i-- {
		r = r.add(r)
		if k.Bit(i) == 1 {
			r = r.add(a)
		}
	}
	return
}
func (a point) bytes() []byte {
	b := make([]byte, 33)
	b[0] = 2 + byte(a.y.Bit(0))
	a.x.FillBytes(b[1:])
	return b
}
func parsePoint(b []byte) (point, error) {
	bad := errors.New("not a public key")
	if len(b) != 33 || b[0]&^1 != 2 {
		return point{}, bad
	}
	x := new(big.Int).SetBytes(b[1:])
	y2 := new(big.Int).Exp(x, big.NewInt(3), secP)
	y := new(big.Int).ModSqrt(mod(y2.Add(y2, big.NewInt(7))), secP)
	if x.Cmp(secP) >= 0 || y == nil {
		return point{}, bad
	}
	if y.Bit(0) != uint(b[0]&1) {
		y.Sub(secP, y)
	}
	return point{x, y}, nil
}

// childPub is BIP-32's public derivation for an unhardened index.
func childPub(pub, chain []byte, i uint32) (p, c []byte, err error) {
	m := hmac.New(sha512.New, chain)
	m.Write(pub)
	m.Write(binary.BigEndian.AppendUint32(nil, i))
	h := m.Sum(nil)
	k := new(big.Int).SetBytes(h[:32])
	par, err := parsePoint(pub)
	if err != nil {
		return nil, nil, err
	}
	r := secG.mul(k).add(par)
	if k.Cmp(secN) >= 0 || r.x == nil {
		return nil, nil, errors.New("unusable index")
	}
	return r.bytes(), h[32:], nil
}

func verify(pub, hash, sig []byte) bool {
	q, err := parsePoint(pub)
	if err != nil || len(sig) != 64 {
		return false
	}
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	if r.Sign() == 0 || s.Sign() == 0 || r.Cmp(secN) >= 0 || s.Cmp(new(big.Int).Rsh(secN, 1)) > 0 {
		return false
	}
	w := new(big.Int).ModInverse(s, secN)
	u1 := new(big.Int).Mul(new(big.Int).SetBytes(hash), w)
	u2 := new(big.Int).Mul(r, w)
	x := secG.mul(u1.Mod(u1, secN)).add(q.mul(u2.Mod(u2, secN)))
	return x.x != nil && new(big.Int).Mod(x.x, secN).Cmp(r) == 0
}
