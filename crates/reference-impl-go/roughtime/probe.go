// Package roughtime independently verifies the bounded RFC 10049 v1 client
// profile used by Prudent and imports bounded time from the local Linux publisher.
package roughtime

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"math"

	"filippo.io/edwards25519"
)

const (
	magic            = "ROUGHTIM"
	headerBytes      = 12
	requestBodyBytes = 1024
	requestBytes     = headerBytes + requestBodyBytes
	hashBytes        = 32
	delegationDomain = "Roughtime v1 delegation signature\x00"
	responseDomain   = "Roughtime v1 response signature\x00"
)

var (
	ErrKey         = errors.New("invalid Roughtime key")
	ErrFrame       = errors.New("invalid Roughtime frame")
	ErrMessage     = errors.New("invalid Roughtime message")
	ErrVersion     = errors.New("invalid Roughtime version")
	ErrBinding     = errors.New("Roughtime response does not bind this request")
	ErrDelegation  = errors.New("invalid Roughtime delegation")
	ErrResponse    = errors.New("invalid signed Roughtime response")
	ErrBounds      = errors.New("Roughtime time or delay exceeds bounds")
	ErrCausalOrder = errors.New("Roughtime responses contradict causal order")
	ErrElapsed     = errors.New("invalid Roughtime elapsed reading")
	ErrServerSet   = errors.New("Roughtime measurement requires distinct pins")
)

type Probe struct {
	wire  [requestBytes]byte
	key   [ed25519.PublicKeySize]byte
	nonce [32]byte
}

type ProbeLimits struct {
	MaxRoundTripMS   uint64
	MaxRadiusSeconds uint32
}

type Interval struct {
	EarliestMS uint64
	LatestMS   uint64
}

type Observation struct {
	Processing Interval
	Received   Interval
}

func NewProbe(key [ed25519.PublicKeySize]byte, nonce [32]byte) (Probe, error) {
	if !validPoint(key[:]) {
		return Probe{}, ErrKey
	}
	id := hash32([]byte{0xff}, key[:])
	var wire [requestBytes]byte
	copy(wire[:], magic)
	binary.LittleEndian.PutUint32(wire[8:], requestBodyBytes)
	// Section 4.2 defines implicit offset zero and a sorted header.
	// With these fixed fields the numeric order is VER, SRV, NONC, TYPE, ZZZZ.
	body := wire[headerBytes:]
	for i, number := range []uint32{5, 4, 36, 68, 72} {
		binary.LittleEndian.PutUint32(body[i*4:], number)
	}
	copy(body[20:40], "VER\x00SRV\x00NONCTYPEZZZZ")
	binary.LittleEndian.PutUint32(body[40:44], 1)
	copy(body[44:76], id[:])
	copy(body[76:108], nonce[:])
	return Probe{wire: wire, key: key, nonce: nonce}, nil
}

func (p Probe) Request() [requestBytes]byte {
	return p.wire
}

func (p Probe) Verify(packet []byte, roundTripMS uint64, limits ProbeLimits) (Observation, error) {
	if limits.MaxRoundTripMS == 0 || roundTripMS > limits.MaxRoundTripMS {
		return Observation{}, ErrBounds
	}
	response, err := unpack(packet)
	if err != nil {
		return Observation{}, err
	}
	if read32(response["TYPE"]) != 1 {
		return Observation{}, ErrMessage
	}
	if !bytes.Equal(response["NONC"], p.nonce[:]) {
		return Observation{}, ErrBinding
	}

	certificate, err := parse(response["CERT"])
	if err != nil {
		return Observation{}, err
	}
	delegation := certificate["DELE"]
	if !verify(p.key[:], delegationDomain, delegation, certificate["SIG\x00"]) {
		return Observation{}, ErrDelegation
	}
	keys, err := parse(delegation)
	if err != nil {
		return Observation{}, err
	}

	signed := response["SREP"]
	if !verify(keys["PUBK"], responseDomain, signed, response["SIG\x00"]) {
		return Observation{}, ErrResponse
	}
	reply, err := parse(signed)
	if err != nil {
		return Observation{}, err
	}
	if read32(reply["VER\x00"]) != 1 || !validVersions(reply["VERS"]) {
		return Observation{}, ErrVersion
	}
	midpoint, midOK := read64(reply["MIDP"])
	first, firstOK := read64(keys["MINT"])
	last, lastOK := read64(keys["MAXT"])
	if !midOK || !firstOK || !lastOK {
		return Observation{}, ErrMessage
	}
	if midpoint < first || midpoint > last {
		return Observation{}, ErrDelegation
	}

	index, path, root := response["INDX"], response["PATH"], reply["ROOT"]
	if len(index) != 4 || len(root) != hashBytes || path == nil || len(path)%hashBytes != 0 || len(path) > 32*hashBytes {
		return Observation{}, ErrMessage
	}
	if !merkleMatches(p.wire[:], path, binary.LittleEndian.Uint32(index), root) {
		return Observation{}, ErrBinding
	}

	radius := read32(reply["RADI"])
	if radius == 0 || radius > limits.MaxRadiusSeconds {
		return Observation{}, ErrBounds
	}
	r := uint64(radius)
	if midpoint < r || midpoint > math.MaxUint64/1000-r {
		return Observation{}, ErrBounds
	}
	processing := Interval{(midpoint - r) * 1000, (midpoint + r) * 1000}
	if roundTripMS > math.MaxUint64-processing.LatestMS {
		return Observation{}, ErrBounds
	}
	return Observation{
		Processing: processing,
		Received:   Interval{processing.EarliestMS, processing.LatestMS + roundTripMS},
	}, nil
}

func unpack(packet []byte) (map[string][]byte, error) {
	if len(packet) < headerBytes || len(packet) > requestBytes ||
		string(packet[:8]) != magic ||
		int(binary.LittleEndian.Uint32(packet[8:12])) != len(packet)-headerBytes {
		return nil, ErrFrame
	}
	return parse(packet[headerBytes:])
}

func parse(body []byte) (map[string][]byte, error) {
	if len(body) < 8 || len(body) > requestBodyBytes {
		return nil, ErrMessage
	}
	count := binary.LittleEndian.Uint32(body)
	if count == 0 || count > uint32(len(body)/8) {
		return nil, ErrMessage
	}
	header := body[:8*count]
	values := body[8*count:]
	fields := make(map[string][]byte, count)
	var previousTag, begin uint32
	for i := uint32(0); i < count; i++ {
		tag := header[4*(count+i) : 4*(count+i+1)]
		number := binary.LittleEndian.Uint32(tag)
		name := bytes.TrimRight(tag, "\x00")
		if number <= previousTag || !validTag(name) {
			return nil, ErrMessage
		}
		end := uint32(len(values))
		if i+1 < count {
			end = binary.LittleEndian.Uint32(header[4*(i+1):])
			if end%4 != 0 {
				return nil, ErrMessage
			}
		}
		if end < begin || end > uint32(len(values)) {
			return nil, ErrMessage
		}
		fields[string(tag)] = values[begin:end]
		previousTag, begin = number, end
	}
	return fields, nil
}

func validTag(tag []byte) bool {
	if len(tag) == 0 {
		return false
	}
	for _, ch := range tag {
		if ch < 'A' || ch > 'Z' {
			return false
		}
	}
	return true
}

func validVersions(wire []byte) bool {
	if len(wire) < 4 || len(wire)%4 != 0 || len(wire) > 4*32 {
		return false
	}
	var present bool
	var previous uint32
	for offset := 0; offset < len(wire); offset += 4 {
		version := binary.LittleEndian.Uint32(wire[offset:])
		if offset > 0 && version <= previous {
			return false
		}
		present = present || version == 1
		previous = version
	}
	return present
}

func read32(wire []byte) uint32 {
	if len(wire) != 4 {
		return 0
	}
	return binary.LittleEndian.Uint32(wire)
}

func read64(wire []byte) (uint64, bool) {
	if len(wire) != 8 {
		return 0, false
	}
	return binary.LittleEndian.Uint64(wire), true
}

func validPoint(wire []byte) bool {
	point, err := new(edwards25519.Point).SetBytes(wire)
	return err == nil && new(edwards25519.Point).MultByCofactor(point).Equal(edwards25519.NewIdentityPoint()) == 0
}

func verify(key []byte, domain string, wire, signature []byte) bool {
	return len(signature) == ed25519.SignatureSize &&
		validPoint(key) && validPoint(signature[:hashBytes]) &&
		ed25519.Verify(ed25519.PublicKey(key), append([]byte(domain), wire...), signature)
}

func hash32(parts ...[]byte) [hashBytes]byte {
	hash := sha512.New()
	for _, part := range parts {
		_, _ = hash.Write(part)
	}
	return [hashBytes]byte(hash.Sum(nil)[:hashBytes])
}

func merkleMatches(request, path []byte, index uint32, root []byte) bool {
	node := hash32([]byte{0}, request)
	for len(path) != 0 {
		sibling := path[:hashBytes]
		if index%2 == 0 {
			node = hash32([]byte{1}, node[:], sibling)
		} else {
			node = hash32([]byte{1}, sibling, node[:])
		}
		path = path[hashBytes:]
		index /= 2
	}
	return index == 0 && bytes.Equal(node[:], root)
}
