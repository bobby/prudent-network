package transparency

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"math/bits"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/mod/sumdb/note"
)

const (
	maxCheckpointBytes             = 16 * 1024
	maxCheckpointLineBytes         = 4096
	maxCheckpointVerifierBytes     = 4096
	maxCheckpointOriginBytes       = 512
	maxCheckpointNameBytes         = 255
	maxCheckpointSignatures        = 100
	maxCheckpointExtensions        = 32
	maxCheckpointConsistencyHashes = 65
	checkpointLifetimeSeconds      = 24 * 60 * 60
)

var ErrCheckpoint = errors.New("invalid pinned checkpoint or log progression")

// CheckpointPin selects the expected origin and verifies signed notes with
// the full Ed25519 key. The note's short key hint never selects a trust root.
type CheckpointPin struct {
	origin   string
	verifier note.Verifier
	logID    [32]byte
}

func NewCheckpointPin(origin, verifierKey string) (CheckpointPin, error) {
	if origin == "" || len(origin) > maxCheckpointOriginBytes ||
		!utf8.ValidString(origin) || strings.ContainsAny(origin, "\r\n") || len(verifierKey) > maxCheckpointVerifierBytes {
		return CheckpointPin{}, ErrCheckpoint
	}
	parts := strings.SplitN(verifierKey, "+", 3)
	if len(parts) != 3 || len(parts[0]) > maxCheckpointNameBytes || len(parts[1]) != 8 {
		return CheckpointPin{}, ErrCheckpoint
	}
	decodedHint, err := hex.DecodeString(parts[1])
	if err != nil || hex.EncodeToString(decodedHint) != parts[1] {
		return CheckpointPin{}, ErrCheckpoint
	}
	key, err := base64.StdEncoding.Strict().DecodeString(parts[2])
	if err != nil || len(key) != 33 || key[0] != 1 {
		return CheckpointPin{}, ErrCheckpoint
	}
	verifier, err := note.NewVerifier(verifierKey)
	if err != nil {
		return CheckpointPin{}, ErrCheckpoint
	}
	material := append(append([]byte(parts[0]), '\n'), key...)
	return CheckpointPin{origin, verifier, sha256.Sum256(material)}, nil
}

func (p CheckpointPin) LogID() [32]byte {
	return p.logID
}

// CheckpointFloor is the observation the relying Site retains independently
// across restoration. The timestamp is the Site's observation, not note text.
type CheckpointFloor struct {
	Origin                      string
	LogID, RootHash             [32]byte
	TreeSize, ObservedAtSeconds uint64
}

// TrustedCheckpoint is a verified note matched to a retained observation or
// advanced through a verified append-only proof.
type TrustedCheckpoint struct {
	floor    CheckpointFloor
	verified bool
}

func (c TrustedCheckpoint) Floor() CheckpointFloor {
	return c.floor
}

func (c TrustedCheckpoint) ValidAt(nowMS uint64) bool {
	seconds := nowMS / 1000
	return c.verified && seconds >= c.floor.ObservedAtSeconds &&
		seconds-c.floor.ObservedAtSeconds < checkpointLifetimeSeconds
}

// CheckpointReference is the tree reference carried by an inclusion receipt.
type CheckpointReference struct {
	TreeSize uint64
	RootHash [32]byte
}

// CheckpointReceipt authenticates a specific inclusion reference for the
// freshness window of a verified head. It carries no authority to advance
// the log from that historical reference.
type CheckpointReceipt struct {
	head      TrustedCheckpoint
	reference CheckpointReference
}

func (c TrustedCheckpoint) Receipt() CheckpointReceipt {
	return CheckpointReceipt{c, c.floor.reference()}
}

func (r CheckpointReceipt) Reference() CheckpointReference {
	return r.reference
}

func (r CheckpointReceipt) HeadFloor() CheckpointFloor {
	return r.head.floor
}

func (r CheckpointReceipt) ValidAt(nowMS uint64) bool {
	return r.head.ValidAt(nowMS)
}

// ExpiresAtMS returns the exclusive freshness deadline of the head that
// authenticated the receipt. A zero receipt has no usable deadline.
func (r CheckpointReceipt) ExpiresAtMS() uint64 {
	if !r.head.verified {
		return 0
	}
	const lastSecond = math.MaxUint64 / 1000
	if r.head.floor.ObservedAtSeconds > lastSecond-checkpointLifetimeSeconds {
		return math.MaxUint64
	}
	return (r.head.floor.ObservedAtSeconds + checkpointLifetimeSeconds) * 1000
}

func (f CheckpointFloor) reference() CheckpointReference {
	return CheckpointReference{f.TreeSize, f.RootHash}
}

// Restore checks the signed note against an independently retained log ID,
// root, size and observation time. The operator supplies the initial floor.
func (p CheckpointPin) Restore(wire []byte, floor CheckpointFloor) (TrustedCheckpoint, error) {
	actual, err := p.verify(wire, floor.ObservedAtSeconds)
	if err != nil || actual != floor {
		return TrustedCheckpoint{}, ErrCheckpoint
	}
	return TrustedCheckpoint{floor, true}, nil
}

// Observe authenticates a newer note and its append-only edge to the trusted
// head. An unchanged head retains its original observation. The caller owns
// atomic replacement and independent retention of the returned floor.
func (p CheckpointPin) Observe(previous TrustedCheckpoint, wire []byte, proof [][32]byte, observedAtSeconds uint64) (TrustedCheckpoint, error) {
	if !p.accepts(previous) || len(proof) > maxCheckpointConsistencyHashes {
		return TrustedCheckpoint{}, ErrCheckpoint
	}
	next, err := p.verify(wire, observedAtSeconds)
	if err != nil {
		return TrustedCheckpoint{}, err
	}
	return advanceCheckpoint(previous, next, proof)
}

func (p CheckpointPin) accepts(previous TrustedCheckpoint) bool {
	return previous.verified && previous.floor.LogID == p.logID && previous.floor.Origin == p.origin
}

func advanceCheckpoint(previous TrustedCheckpoint, next CheckpointFloor, proof [][32]byte) (TrustedCheckpoint, error) {
	old := previous.floor
	if next.TreeSize == old.TreeSize && next.RootHash == old.RootHash {
		return previous, nil
	}
	if next.TreeSize <= old.TreeSize || next.ObservedAtSeconds < old.ObservedAtSeconds ||
		!verifyConsistency(old, next, proof) {
		return TrustedCheckpoint{}, ErrCheckpoint
	}
	return TrustedCheckpoint{next, true}, nil
}

func (p CheckpointPin) verify(wire []byte, observedAtSeconds uint64) (CheckpointFloor, error) {
	if p.verifier == nil || len(wire) > maxCheckpointBytes {
		return CheckpointFloor{}, ErrCheckpoint
	}
	if err := checkNoteBounds(wire); err != nil {
		return CheckpointFloor{}, err
	}
	signed, err := note.Open(wire, note.VerifierList(p.verifier))
	if err != nil {
		return CheckpointFloor{}, ErrCheckpoint
	}
	lines := strings.Split(strings.TrimSuffix(signed.Text, "\n"), "\n")
	if len(lines) < 3 || len(lines) > 3+maxCheckpointExtensions || lines[0] != p.origin {
		return CheckpointFloor{}, ErrCheckpoint
	}
	size, err := strconv.ParseUint(lines[1], 10, 64)
	if err != nil || strconv.FormatUint(size, 10) != lines[1] {
		return CheckpointFloor{}, ErrCheckpoint
	}
	root, err := base64.StdEncoding.Strict().DecodeString(lines[2])
	if err != nil || len(root) != 32 {
		return CheckpointFloor{}, ErrCheckpoint
	}
	for _, extension := range lines[3:] {
		if extension == "" {
			return CheckpointFloor{}, ErrCheckpoint
		}
	}
	return CheckpointFloor{p.origin, p.logID, [32]byte(root), size, observedAtSeconds}, nil
}

func checkNoteBounds(wire []byte) error {
	separator := bytes.LastIndex(wire, []byte("\n\n"))
	if separator < 0 || separator+2 >= len(wire)-1 || wire[len(wire)-1] != '\n' {
		return ErrCheckpoint
	}
	for line := range bytes.SplitSeq(wire, []byte{'\n'}) {
		if len(line) > maxCheckpointLineBytes {
			return ErrCheckpoint
		}
	}
	signatures := bytes.Split(wire[separator+2:len(wire)-1], []byte{'\n'})
	if len(signatures) > maxCheckpointSignatures {
		return ErrCheckpoint
	}
	type signer struct {
		name string
		hint uint32
	}
	seen := make(map[signer]struct{}, len(signatures))
	for _, line := range signatures {
		sig, ok := bytes.CutPrefix(line, []byte("— "))
		if !ok {
			return ErrCheckpoint
		}
		name, encoded, ok := bytes.Cut(sig, []byte{' '})
		if !ok || len(name) == 0 || len(name) > maxCheckpointNameBytes {
			return ErrCheckpoint
		}
		decoded, err := base64.StdEncoding.Strict().DecodeString(string(encoded))
		if err != nil || len(decoded) < 4 {
			return ErrCheckpoint
		}
		identity := signer{string(name), binary.BigEndian.Uint32(decoded[:4])}
		if _, duplicate := seen[identity]; duplicate {
			return ErrCheckpoint
		}
		seen[identity] = struct{}{}
	}
	return nil
}

func verifyConsistency(old, next CheckpointFloor, path [][32]byte) bool {
	if old.TreeSize == 0 {
		return len(path) == 0
	}
	left, right, ok := consistencyRoots(0, next.TreeSize, old.TreeSize, old.RootHash, path)
	return ok && left == old.RootHash && right == next.RootHash
}

// Reconstruct both roots from a prefix proof. Internal nodes consume one
// sibling, so the public proof cap also bounds recursion.
func consistencyRoots(start, end, oldSize uint64, oldRoot [32]byte, path [][32]byte) ([32]byte, [32]byte, bool) {
	if oldSize == end {
		if start == 0 && len(path) == 0 {
			return oldRoot, oldRoot, true
		}
		if start != 0 && len(path) == 1 {
			return path[0], path[0], true
		}
		return [32]byte{}, [32]byte{}, false
	}
	if len(path) == 0 {
		return [32]byte{}, [32]byte{}, false
	}
	last := len(path) - 1
	boundary := start + (uint64(1) << (bits.Len64(end-start-1) - 1))
	if oldSize <= boundary {
		old, next, ok := consistencyRoots(start, boundary, oldSize, oldRoot, path[:last])
		return old, checkpointParent(next, path[last]), ok
	}
	old, next, ok := consistencyRoots(boundary, end, oldSize, oldRoot, path[:last])
	return checkpointParent(path[last], old), checkpointParent(path[last], next), ok
}

func checkpointParent(left, right [32]byte) [32]byte {
	input := [65]byte{1}
	copy(input[1:33], left[:])
	copy(input[33:], right[:])
	return sha256.Sum256(input[:])
}
