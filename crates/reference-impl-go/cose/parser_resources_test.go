package cose

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

const (
	resourceDepth     = 32
	resourceItems     = 65_536
	resourceEntries   = 16_384
	resourceTestBytes = 1024 * 1024
)

var (
	errResourceBytes   = errors.New("CBOR input exceeds byte limit")
	errResourceDepth   = errors.New("CBOR container exceeds depth limit")
	errResourceItems   = errors.New("CBOR input exceeds item limit")
	errResourceEntries = errors.New("CBOR container exceeds entry limit")
	errResourceCBOR    = errors.New("incomplete or malformed definite CBOR item")
)

// checkCBORResources is the independent ADR-0086 test witness. The production
// Go codecs parse fixed shapes and enforce their tighter field limits directly.
func checkCBORResources(wire []byte, maxBytes int) error {
	if len(wire) > maxBytes {
		return errResourceBytes
	}
	remainingItems := resourceItems
	rest, err := consumeResourceItem(wire, 0, &remainingItems)
	if err == nil && len(rest) != 0 {
		return errResourceCBOR
	}
	return err
}

func consumeResourceItem(wire []byte, depth int, remainingItems *int) ([]byte, error) {
	if *remainingItems == 0 {
		return nil, errResourceItems
	}
	*remainingItems -= 1
	if len(wire) == 0 {
		return nil, errResourceCBOR
	}
	major, extra := wire[0]>>5, wire[0]&31
	rest := wire[1:]
	value := uint64(extra)
	if extra >= 24 {
		if extra > 27 {
			return nil, errResourceCBOR
		}
		width := 1 << (extra - 24)
		if len(rest) < width {
			return nil, errResourceCBOR
		}
		value = 0
		for _, part := range rest[:width] {
			value = value<<8 | uint64(part)
		}
		rest = rest[width:]
	}
	if major == 2 || major == 3 {
		if value > uint64(len(rest)) {
			return nil, errResourceCBOR
		}
		return rest[int(value):], nil
	}
	if major < 4 || major > 6 {
		return rest, nil
	}
	if major != 6 && value > resourceEntries {
		return nil, errResourceEntries
	}
	// Reject even an empty container at this depth before recursing.
	if depth == resourceDepth {
		return nil, errResourceDepth
	}
	children := value
	switch major {
	case 5:
		children *= 2
	case 6:
		children = 1
	}
	for range children {
		next, err := consumeResourceItem(rest, depth+1, remainingItems)
		if err != nil {
			return nil, err
		}
		rest = next
	}
	return rest, nil
}

func TestLockedCBORResourceVectors(t *testing.T) {
	for _, vector := range []struct {
		name string
		want error
	}{
		{"positive/depth-32.cbor", nil},
		{"negative/depth-33.cbor", errResourceDepth},
		{"negative/map-entries-16385.cbor", errResourceEntries},
	} {
		t.Run(vector.name, func(t *testing.T) {
			path := filepath.Join("..", "..", "..", "spec", "vectors", "parser", vector.name)
			wire, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := checkCBORResources(wire, resourceTestBytes); got != vector.want {
				t.Fatalf("resource check = %v, want %v", got, vector.want)
			}
		})
	}
}

func TestCBORResourceWitnessBoundaries(t *testing.T) {
	deep := bytes.Repeat([]byte{0x81}, 32)
	wideTree := func(lastArraySize int) []byte {
		wire := []byte{0x84}
		for _, size := range []int{16_384, 16_384, 16_384, lastArraySize} {
			wire = append(wire, 0x99, byte(size>>8), byte(size))
			wire = append(wire, make([]byte, size)...)
		}
		return wire
	}
	lastArrayAtLimit := 16_384 - 5 // Four child arrays and their parent also count.

	for _, test := range []struct {
		name string
		wire []byte
		want error
	}{
		{"exact item limit", wideTree(lastArrayAtLimit), nil},
		{"too many items", wideTree(lastArrayAtLimit + 1), errResourceItems},
		{"overlarge array", []byte{0x99, 0x40, 0x01}, errResourceEntries},
		{"empty nested container", append(bytes.Clone(deep), 0x80), errResourceDepth},
		{"nested tag", append(bytes.Clone(deep), 0xc0, 0), errResourceDepth},
		{"opaque bytes", append([]byte{0x58, 32}, deep...), nil},
		{"definite map pair", []byte{0xa1, 0, 1}, nil},
		{"missing map value", []byte{0xa1, 0}, errResourceCBOR},
		{"indefinite array", []byte{0x9f, 0xff}, errResourceCBOR},
		{"truncation", []byte{0x58}, errResourceCBOR},
		{"oversized byte string", []byte{0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, errResourceCBOR},
		{"trailing item", []byte{0, 0}, errResourceCBOR},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := checkCBORResources(test.wire, resourceTestBytes); got != test.want {
				t.Fatalf("resource check = %v, want %v", got, test.want)
			}
		})
	}
	if got := checkCBORResources([]byte{0}, 0); got != errResourceBytes {
		t.Fatalf("zero byte budget: got %v, want %v", got, errResourceBytes)
	}
}
