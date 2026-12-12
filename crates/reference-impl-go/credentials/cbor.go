package credentials

import (
	"encoding/binary"
	"fmt"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// claimReader accepts only the major types and shortest encodings required by
// the fixed credential schema. Individual callers supply the field's limit.
type claimReader struct {
	wire []byte
	pos  int
	err  error
}

func (r *claimReader) fail(field string) {
	if r.err == nil {
		r.err = fmt.Errorf("%w: %s", ErrClaim, field)
	}
}

func (r *claimReader) take(n int, field string) []byte {
	if r.err != nil {
		return nil
	}
	if n > len(r.wire)-r.pos {
		r.fail(field)
		return nil
	}
	start := r.pos
	r.pos += n
	return r.wire[start:r.pos]
}

func (r *claimReader) head(major byte, limit uint64, field string) uint64 {
	b := r.take(1, field)
	if b == nil {
		return 0
	}
	if b[0]>>5 != major {
		r.fail(field)
		return 0
	}
	n := uint64(b[0] & 31)
	if n >= 24 {
		if n > 27 {
			r.fail(field)
			return 0
		}
		width := 1 << (n - 24)
		b := r.take(width, field)
		if b == nil {
			return 0
		}
		n = 0
		for _, next := range b {
			n = n<<8 | uint64(next)
		}
		if (width == 1 && n < 24) || (width == 2 && n <= 0xff) ||
			(width == 4 && n <= 0xffff) || (width == 8 && n <= 0xffffffff) {
			r.fail(field)
		}
	}
	if n > limit {
		r.fail(field)
		return 0
	}
	return n
}

func (r *claimReader) exact(major byte, count uint64, field string) {
	if r.head(major, count, field) != count {
		r.fail(field)
	}
}

func (r *claimReader) key(key string) {
	if r.text(len(key), key) != key {
		r.fail(key)
	}
}

func (r *claimReader) text(limit int, field string) string {
	n := r.head(3, uint64(limit), field)
	data := r.take(int(n), field)
	if !utf8.Valid(data) || !norm.NFC.IsNormal(data) {
		r.fail(field)
	}
	return string(data)
}

func (r *claimReader) fixedBytes(out []byte, field string) {
	r.exact(2, uint64(len(out)), field)
	copy(out, r.take(len(out), field))
}

func appendHead(wire []byte, major byte, n uint64) []byte {
	tag := major << 5
	switch {
	case n < 24:
		return append(wire, tag|byte(n))
	case n <= 0xff:
		return append(wire, tag|24, byte(n))
	case n <= 0xffff:
		return binary.BigEndian.AppendUint16(append(wire, tag|25), uint16(n))
	case n <= 0xffffffff:
		return binary.BigEndian.AppendUint32(append(wire, tag|26), uint32(n))
	default:
		return binary.BigEndian.AppendUint64(append(wire, tag|27), n)
	}
}

func appendText(wire []byte, value string) []byte {
	return append(appendHead(wire, 3, uint64(len(value))), value...)
}

func appendBytes(wire, value []byte) []byte {
	return append(appendHead(wire, 2, uint64(len(value))), value...)
}
