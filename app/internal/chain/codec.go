package chain

import (
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"math/big"
	"math/bits"
	"strings"
)

// blake2b without a key, as in RFC 7693.
var b2IV = [8]uint64{0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1, 0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179}

func blake2b(out int, in ...[]byte) []byte {
	return blake2bWith(0, [2]uint64{}, out, bytes.Join(in, nil))
}

// blake2bKey is the same with a key, blake2bTag with the 16-byte label Zcash uses.
func blake2bKey(key []byte, out int, d []byte) []byte {
	return blake2bWith(uint64(len(key))<<8, [2]uint64{}, out, append(append(bytes.Clone(key), make([]byte, 128-len(key))...), d...))
}
func blake2bTag(tag string, out int, d []byte) []byte {
	return blake2bWith(0, [2]uint64{binary.LittleEndian.Uint64([]byte(tag)), binary.LittleEndian.Uint64([]byte(tag)[8:])}, out, d)
}

var b2Sigma = [10][16]byte{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
	{11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4}, {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
	{9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13}, {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
	{12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11}, {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
	{6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5}, {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0}}

func blake2bWith(key uint64, tag [2]uint64, out int, d []byte) []byte {
	h := b2IV
	h[0] ^= 0x01010000 ^ uint64(out) ^ key
	h[6], h[7] = h[6]^tag[0], h[7]^tag[1]
	for t := 0; ; {
		var b [128]byte
		n := copy(b[:], d)
		d = d[n:]
		t += n
		last := len(d) == 0
		var m [16]uint64
		for i := range m {
			m[i] = binary.LittleEndian.Uint64(b[8*i:])
		}
		var v [16]uint64
		copy(v[:], h[:])
		copy(v[8:], b2IV[:])
		v[12] ^= uint64(t)
		if last {
			v[14] = ^v[14]
		}
		for r := 0; r < 12; r++ {
			s := b2Sigma[r%10]
			g := func(a, b, c, d int, x, y uint64) {
				v[a] += v[b] + x
				v[d] = bits.RotateLeft64(v[d]^v[a], -32)
				v[c] += v[d]
				v[b] = bits.RotateLeft64(v[b]^v[c], -24)
				v[a] += v[b] + y
				v[d] = bits.RotateLeft64(v[d]^v[a], -16)
				v[c] += v[d]
				v[b] = bits.RotateLeft64(v[b]^v[c], -63)
			}
			for i := 0; i < 4; i++ {
				g(i, 4+i, 8+i, 12+i, m[s[2*i]], m[s[2*i+1]])
			}
			for i := 0; i < 4; i++ {
				g(i, 4+(i+1)%4, 8+(i+2)%4, 12+(i+3)%4, m[s[8+2*i]], m[s[9+2*i]])
			}
		}
		for i := range h {
			h[i] ^= v[i] ^ v[i+8]
		}
		if last {
			break
		}
	}
	r := make([]byte, 64)
	for i, x := range h {
		binary.LittleEndian.PutUint64(r[8*i:], x)
	}
	return r[:out]
}

func crc16(d []byte) (c uint16) {
	for _, b := range d {
		c ^= uint16(b) << 8
		for i := 0; i < 8; i++ {
			if c&0x8000 != 0 {
				c = c<<1 ^ 0x1021
			} else {
				c <<= 1
			}
		}
	}
	return
}

const xrp58 = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"

// unbase58 decodes to exactly n bytes, and only from the one correct spelling.
func unbase58(alphabet, s string, n int) ([]byte, bool) {
	v := new(big.Int)
	if len(s) > 120 {
		return nil, false
	}
	for _, c := range s {
		i := strings.IndexRune(alphabet, c)
		if i < 0 {
			return nil, false
		}
		v.Add(v.Mul(v, big.NewInt(58)), big.NewInt(int64(i)))
	}
	if v.BitLen() > 8*n {
		return nil, false
	}
	b := v.FillBytes(make([]byte, n))
	return b, base58With(alphabet, b) == s
}
func base58With(alphabet string, b []byte) string {
	return strings.Map(func(r rune) rune { return rune(alphabet[strings.IndexRune(b58, r)]) }, Base58(b))
}

// unbase58check takes n payload bytes, version included, with their checksum.
func unbase58check(alphabet, s string, n int) ([]byte, bool) {
	b, ok := unbase58(alphabet, s, n+4)
	if !ok || !bytes.Equal(sha256d(b[:n])[:4], b[n:]) {
		return nil, false
	}
	return b[:n], true
}
func base58check(b []byte) string { return Base58(append(b[:len(b):len(b)], sha256d(b)[:4]...)) }

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func unbase32(s string, n int) ([]byte, bool) {
	b, err := b32.DecodeString(s)
	return b, err == nil && len(b) == n && b32.EncodeToString(b) == s
}

// unbech32 is the original bech32, for Cosmos and Cardano.
func unbech32(hrp, s string) ([]byte, bool) {
	rest, ok := strings.CutPrefix(s, hrp+"1")
	if !ok || len(rest) < 7 || len(rest) > 200 {
		return nil, false
	}
	var d []byte
	for _, c := range []byte(rest) {
		i := strings.IndexByte(bech, c)
		if i < 0 {
			return nil, false
		}
		d = append(d, byte(i))
	}
	if polymod(append(expand(hrp), d...)) != 1 {
		return nil, false
	}
	return regroup(d[:len(d)-6], 5, 8, false)
}

// uncash decodes "prefix:..." addresses (Bitcoin Cash, Kaspa) to version byte and payload.
func uncash(hrp, s string) ([]byte, bool) {
	rest, ok := strings.CutPrefix(s, hrp+":")
	if !ok || len(rest) < 9 || len(rest) > 120 {
		return nil, false
	}
	d := []byte{}
	for _, c := range []byte(rest) {
		i := strings.IndexByte(bech, c)
		if i < 0 {
			return nil, false
		}
		d = append(d, byte(i))
	}
	if cashmod(hrp, d) != 0 {
		return nil, false
	}
	return regroup(d[:len(d)-8], 5, 8, false)
}
func cashmod(hrp string, d []byte) uint64 {
	c := uint64(1)
	step := func(x byte) {
		t := c >> 35
		c = (c&0x07ffffffff)<<5 ^ uint64(x)
		for i, g := range [5]uint64{0x98f2bc8e61, 0x79b76d99e2, 0xf33e5fb3c4, 0xae2eabe2a8, 0x1e4f43e470} {
			if t>>i&1 == 1 {
				c ^= g
			}
		}
	}
	for _, x := range []byte(hrp) {
		step(x & 31)
	}
	step(0)
	for _, x := range d {
		step(x)
	}
	return c ^ 1
}
func cashaddr(hrp string, b []byte) string {
	d, _ := regroup(b, 8, 5, true)
	c := cashmod(hrp, append(d[:len(d):len(d)], 0, 0, 0, 0, 0, 0, 0, 0))
	for i := 0; i < 8; i++ {
		d = append(d, byte(c>>(5*(7-i))&31))
	}
	s := hrp + ":"
	for _, v := range d {
		s += string(bech[v])
	}
	return s
}

// facts builds the little-endian request a device turns into a payment.
type facts struct{ b []byte }

func (f *facts) u8(v int) *facts      { f.b = append(f.b, byte(v)); return f }
func (f *facts) u16(v uint16) *facts  { f.b = binary.LittleEndian.AppendUint16(f.b, v); return f }
func (f *facts) u32(v uint32) *facts  { f.b = binary.LittleEndian.AppendUint32(f.b, v); return f }
func (f *facts) u64(v uint64) *facts  { f.b = binary.LittleEndian.AppendUint64(f.b, v); return f }
func (f *facts) raw(b []byte) *facts  { f.b = append(f.b, b...); return f }
func (f *facts) text(s string) *facts { return f.u8(len(s)).raw([]byte(s)) }
func (f *facts) u128(v *big.Int) *facts {
	b := v.FillBytes(make([]byte, 16))
	for i := 15; i >= 0; i-- {
		f.b = append(f.b, b[i])
	}
	return f
}

// answer splits what the device returns: public key, signature, and the payment it wrote.
func answer(d []byte, secp bool) (pub, sig, pay []byte, err error) {
	p, s := 32, 64
	if secp {
		p, s = 33, 65
	}
	if len(d) <= p+s {
		return nil, nil, nil, errors.New("the device returned an unusable signature")
	}
	return d[:p], d[p : p+s], d[p+s:], nil
}
func pb(field int, d []byte) []byte {
	return append(binary.AppendUvarint([]byte{byte(field<<3 | 2)}, uint64(len(d))), d...)
}
func sha(d []byte) []byte { h := sha256.Sum256(d); return h[:] }
