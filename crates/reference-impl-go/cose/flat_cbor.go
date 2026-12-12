package cose

import (
	"encoding/binary"
	"errors"
)

var errFlat = errors.New("invalid bounded flat CBOR map")

type flatReader struct {
	wire []byte
	pos  int
}

func (r *flatReader) head() (byte, uint64, error) {
	if r.pos >= len(r.wire) {
		return 0, 0, errFlat
	}
	b := r.wire[r.pos]
	r.pos++
	n := uint64(b & 31)
	major := b >> 5
	if n < 24 {
		return major, n, nil
	}
	width := 0
	switch n {
	case 24:
		width = 1
	case 25:
		width = 2
	case 26:
		width = 4
	case 27:
		width = 8
	default:
		return 0, 0, errFlat
	}
	if width > len(r.wire)-r.pos {
		return 0, 0, errFlat
	}
	n = 0
	for _, v := range r.wire[r.pos : r.pos+width] {
		n = n<<8 | uint64(v)
	}
	r.pos += width
	if (width == 1 && n < 24) || (width == 2 && n <= 255) || (width == 4 && n <= 65535) || (width == 8 && n <= 0xffffffff) {
		return 0, 0, errFlat
	}
	return major, n, nil
}

func appendCanonicalUint(out []byte, n uint64) []byte {
	switch {
	case n < 24:
		return append(out, byte(n))
	case n <= 255:
		return append(out, 0x18, byte(n))
	case n <= 65535:
		return binary.BigEndian.AppendUint16(append(out, 0x19), uint16(n))
	case n <= 0xffffffff:
		return binary.BigEndian.AppendUint32(append(out, 0x1a), uint32(n))
	default:
		return binary.BigEndian.AppendUint64(append(out, 0x1b), n)
	}
}
