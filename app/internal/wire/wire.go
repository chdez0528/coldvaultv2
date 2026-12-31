// Package wire frames ColdVault messages into 64-byte packets.
package wire

import (
	"encoding/binary"
	"errors"
	"hash/crc32"
)

const (
	Size    = 64
	MaxData = 2200

	Ping     = 0x0001
	Address  = 0x0010
	Account  = 0x0011
	Identity = 0x0012
	Certify  = 0x0013
	CertPart = 0x0014
	Previous = 0x0021
	Sign     = 0x0020
	Lock     = 0x0030
	Cancel   = 0x0031
	Update   = 0x003F // app: restart into the update screen
	Header   = 0x0043 // update screen: the header in parts, begin, then chunks, then commit
	Begin    = 0x0040
	Chunk    = 0x0041
	Pair1    = 0x0070 // by Bluetooth only, see device/secure.go
	Pair2    = 0x0071
	Resume   = 0x0072
	Air      = 0x0073
	Commit   = 0x0042
	Error    = 0xFFFF
	Reply    = 0x8000
)

type Packet = [Size]byte

type Msg struct {
	Cmd  uint16
	Data []byte
}

func Encode(m Msg) ([]Packet, error) {
	if len(m.Data) > MaxData {
		return nil, errors.New("message too long")
	}
	b := binary.BigEndian.AppendUint16(nil, m.Cmd)
	b = binary.BigEndian.AppendUint16(b, uint16(len(m.Data)))
	b = append(b, m.Data...)
	b = binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b))
	var out []Packet
	for off := 0; off < len(b); {
		p := Packet{0xC0, 0x1D, 0, byte(len(out))}
		if len(out) == 0 {
			binary.BigEndian.PutUint16(p[4:], uint16(len(b)))
			off += copy(p[6:], b)
		} else {
			off += copy(p[4:], b[off:])
		}
		out = append(out, p)
	}
	return out, nil
}

// Reader reassembles packets. The zero value is ready to use.
type Reader struct {
	buf  []byte
	want int
	seq  byte
}

// Feed returns a message once complete. A malformed packet resets the reader.
func (r *Reader) Feed(p Packet) (*Msg, error) {
	bad := func(s string) (*Msg, error) { *r = Reader{}; return nil, errors.New("wire: " + s) }
	if p[0] != 0xC0 || p[1] != 0x1D || p[2] != 0 {
		return bad("bad header")
	}
	if p[3] == 0 {
		*r = Reader{want: int(binary.BigEndian.Uint16(p[4:])), seq: 1}
		if r.want < 8 || r.want > MaxData+8 {
			return bad("bad length")
		}
		r.buf = append(r.buf, p[6:]...)
	} else {
		if r.want == 0 || p[3] != r.seq {
			return bad("out of order")
		}
		r.seq++
		r.buf = append(r.buf, p[4:]...)
	}
	if len(r.buf) < r.want {
		return nil, nil
	}
	b := r.buf[:r.want]
	*r = Reader{}
	n := len(b) - 4
	if binary.BigEndian.Uint32(b[n:]) != crc32.ChecksumIEEE(b[:n]) || int(binary.BigEndian.Uint16(b[2:])) != n-4 {
		return bad("checksum mismatch")
	}
	return &Msg{binary.BigEndian.Uint16(b), b[4:n]}, nil
}
