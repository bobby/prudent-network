//go:build linux || darwin

package transparency

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"

	"github.com/bobby/prudent-network/crates/reference-impl-go/internal/protectedfile"
	"github.com/bobby/prudent-network/crates/reference-impl-go/roughtime"
)

const (
	checkpointStateName     = "checkpoint.json"
	checkpointLockName      = ".checkpoint.lock"
	checkpointStateVersion  = 1
	maxCheckpointStateBytes = 128 * 1024
	maxCheckpointAncestors  = 32
)

var (
	ErrCheckpointStore       = protectedfile.ErrProtection
	ErrCheckpointContinuity  = errors.New("checkpoint differs from the independently retained floor")
	ErrCheckpointFingerprint = errors.New("checkpoint history differs from the independently retained fingerprint")
	ErrCheckpointReceipt     = errors.New("receipt checkpoint is absent from the authenticated lineage")
)

// CheckpointStore retains the current signed head in a protected directory.
// An independently held exact floor is required for every decision and update.
type CheckpointStore struct {
	pin  CheckpointPin
	file *protectedfile.Store
}

type checkpointState struct {
	Version   int                  `json:"v"`
	Floor     CheckpointFloor      `json:"floor"`
	Note      []byte               `json:"note"`
	Ancestors []checkpointAncestor `json:"ancestors,omitempty"`
}

type checkpointAncestor struct {
	Reference CheckpointReference `json:"reference"`
	Proof     []byte              `json:"proof"`
}

// InitializeCheckpointStore provisions the first independently retained floor.
// It refuses to replace an existing head.
func InitializeCheckpointStore(directory string, pin CheckpointPin, note []byte, floor CheckpointFloor) error {
	if _, err := pin.Restore(note, floor); err != nil {
		return err
	}
	file, err := protectedfile.Open(directory, checkpointStateName, checkpointLockName, maxCheckpointStateBytes)
	if err != nil {
		return err
	}
	defer file.Close()
	wire, err := json.Marshal(checkpointState{Version: checkpointStateVersion, Floor: floor, Note: note})
	if err != nil {
		return err
	}
	return file.Initialize(wire)
}

// OpenCheckpointStore reauthenticates existing state against the exact floor.
// Normal opens never initialize state.
func OpenCheckpointStore(directory string, pin CheckpointPin, expected CheckpointFloor) (*CheckpointStore, error) {
	file, err := protectedfile.Open(directory, checkpointStateName, checkpointLockName, maxCheckpointStateBytes)
	if err != nil {
		return nil, err
	}
	store := &CheckpointStore{pin: pin, file: file}
	if _, err := store.Current(expected); err != nil {
		store.Close()
		return nil, err
	}
	return store, nil
}

func (s *CheckpointStore) Close() error {
	return s.file.Close()
}

func (s *CheckpointStore) Current(expected CheckpointFloor) (TrustedCheckpoint, error) {
	var head TrustedCheckpoint
	err := s.file.WithLock(false, func(file *protectedfile.Record) error {
		var err error
		_, head, err = s.readState(file, expected)
		return err
	})
	return head, err
}

// DurableFingerprint returns the ADR-0165 digest of the authenticated head
// and every retained consistency link. A caller must retain the result
// outside the checkpoint backup to verify that backup after restoration.
func (s *CheckpointStore) DurableFingerprint(expected CheckpointFloor) ([32]byte, error) {
	var digest [32]byte
	err := s.file.WithLock(false, func(file *protectedfile.Record) error {
		state, head, err := s.readState(file, expected)
		if err != nil {
			return err
		}
		hash := sha256.New()
		hash.Write([]byte("prudent-checkpoint-history-fingerprint-v1\x00"))
		hash.Write(head.floor.LogID[:])
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], head.floor.ObservedAtSeconds)
		hash.Write(size[:])
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(state.Note)))
		hash.Write(length[:])
		hash.Write(state.Note)
		for _, edge := range state.Ancestors {
			binary.BigEndian.PutUint64(size[:], edge.Reference.TreeSize)
			hash.Write(size[:])
			hash.Write(edge.Reference.RootHash[:])
			binary.BigEndian.PutUint32(length[:], uint32(len(edge.Proof)))
			hash.Write(length[:])
			hash.Write(edge.Proof)
		}
		digest = [32]byte(hash.Sum(nil))
		return nil
	})
	return digest, err
}

// VerifyRecovery checks the restored store against the independently held
// floor and digest. Call it with writes quiesced before returning to service.
func (s *CheckpointStore) VerifyRecovery(expected CheckpointFloor, expectedFingerprint [32]byte) error {
	fingerprint, err := s.DurableFingerprint(expected)
	if err != nil {
		return err
	}
	if fingerprint != expectedFingerprint {
		return ErrCheckpointFingerprint
	}
	return nil
}

// Receipt resolves a reference from the authenticated head or its retained
// consistency chain. The resulting receipt has the current head's lifetime.
func (s *CheckpointStore) Receipt(expected CheckpointFloor, requested CheckpointReference) (CheckpointReceipt, error) {
	var receipt CheckpointReceipt
	err := s.file.WithLock(false, func(file *protectedfile.Record) error {
		state, head, err := s.readState(file, expected)
		if err != nil {
			return err
		}
		if head.floor.reference() == requested {
			receipt = head.Receipt()
			return nil
		}
		for _, edge := range state.Ancestors {
			if edge.Reference == requested {
				receipt = CheckpointReceipt{head, requested}
				return nil
			}
		}
		return ErrCheckpointReceipt
	})
	return receipt, err
}

// Advance verifies a signed append-only observation against the committed head,
// then replaces it atomically. An unchanged observation keeps its old time.
func (s *CheckpointStore) Advance(expected CheckpointFloor, note []byte, proof [][32]byte,
	observedAtSeconds uint64) (TrustedCheckpoint, error) {
	var accepted TrustedCheckpoint
	err := s.file.WithLock(true, func(file *protectedfile.Record) error {
		record, previous, err := s.readState(file, expected)
		if err != nil {
			return err
		}
		next, err := s.pin.Observe(previous, note, proof, observedAtSeconds)
		if err != nil {
			return err
		}
		if next.floor != previous.floor {
			if previous.floor.TreeSize > 0 {
				flat := make([]byte, 0, len(proof)*32)
				for _, sibling := range proof {
					flat = append(flat, sibling[:]...)
				}
				ancestors := record.Ancestors[:min(len(record.Ancestors), maxCheckpointAncestors-1)]
				record.Ancestors = append([]checkpointAncestor{{previous.floor.reference(), flat}}, ancestors...)
			}
			record.Floor = next.floor
			record.Note = note
			wire, err := json.Marshal(record)
			if err != nil {
				return err
			}
			if err := file.Write(wire); err != nil {
				return err
			}
		}
		accepted = next
		return nil
	})
	return accepted, err
}

// Refresh fetches without holding a store lock and then verifies again against
// the exact committed predecessor. The caller retains the returned floor
// independently before using it for subsequent decisions.
func (s *CheckpointStore) Refresh(ctx context.Context, source *CheckpointTileSource, expected CheckpointFloor,
	clock func() (uint64, error)) (TrustedCheckpoint, error) {
	if source == nil || source.pin.logID != s.pin.logID || source.pin.origin != s.pin.origin {
		return TrustedCheckpoint{}, ErrCheckpointStore
	}
	previous, err := s.Current(expected)
	if err != nil {
		return TrustedCheckpoint{}, err
	}
	candidate, err := source.Refresh(ctx, previous, clock)
	if err != nil {
		return TrustedCheckpoint{}, err
	}
	if err := ctx.Err(); err != nil {
		return TrustedCheckpoint{}, err
	}
	return s.Advance(expected, candidate.Note, candidate.proof, candidate.Head.floor.ObservedAtSeconds)
}

// RefreshForReceipt proves that the requested checkpoint belongs to the current
// authenticated log. A reference missing from the retained chain is proved from
// public tiles for this receipt alone. Its proof is never committed to the store.
// The returned head must be retained if verified, even when receipt lookup fails
// after a successful refresh.
func (s *CheckpointStore) RefreshForReceipt(ctx context.Context, source *CheckpointTileSource, expected CheckpointFloor,
	logID [32]byte, requested CheckpointReference, clock func() (roughtime.Interval, error)) (TrustedCheckpoint, CheckpointReceipt, error) {
	if logID != s.pin.logID || requested.TreeSize == 0 || clock == nil {
		return TrustedCheckpoint{}, CheckpointReceipt{}, ErrCheckpointReceipt
	}
	var previous roughtime.Interval
	sample := func() (uint64, error) {
		now, err := clock()
		if err != nil {
			return 0, err
		}
		if now.EarliestMS > now.LatestMS || now.EarliestMS < previous.EarliestMS || now.LatestMS < previous.LatestMS {
			return 0, ErrCheckpoint
		}
		previous = now
		return now.EarliestMS / 1000, nil
	}
	head, err := s.Refresh(ctx, source, expected, sample)
	if err != nil {
		return TrustedCheckpoint{}, CheckpointReceipt{}, err
	}
	receipt, err := s.receiptForRefreshedHead(ctx, source, head, requested)
	if err != nil {
		return head, CheckpointReceipt{}, err
	}
	if _, err := sample(); err != nil {
		return head, CheckpointReceipt{}, err
	}
	if !receipt.ValidAt(previous.EarliestMS) || !receipt.ValidAt(previous.LatestMS) {
		return head, CheckpointReceipt{}, ErrCheckpointReceipt
	}
	if err := ctx.Err(); err != nil {
		return head, CheckpointReceipt{}, err
	}
	return head, receipt, nil
}

func (s *CheckpointStore) receiptForRefreshedHead(ctx context.Context, source *CheckpointTileSource,
	head TrustedCheckpoint, requested CheckpointReference) (CheckpointReceipt, error) {
	receipt, err := s.Receipt(head.floor, requested)
	if !errors.Is(err, ErrCheckpointReceipt) || requested.TreeSize >= head.floor.TreeSize {
		return receipt, err
	}
	ctx, cancel := context.WithTimeout(ctx, checkpointRefreshTimeout)
	defer cancel()
	path, err := source.consistencyPath(ctx, requested.TreeSize, head.floor.TreeSize)
	if err != nil {
		return CheckpointReceipt{}, err
	}
	ancestor := head.floor
	ancestor.TreeSize = requested.TreeSize
	ancestor.RootHash = requested.RootHash
	if !verifyConsistency(ancestor, head.floor, path) {
		return CheckpointReceipt{}, ErrCheckpointReceipt
	}
	if _, err := s.Current(head.floor); err != nil {
		return CheckpointReceipt{}, err
	}
	return CheckpointReceipt{head, requested}, nil
}

func (s *CheckpointStore) readState(file *protectedfile.Record, expected CheckpointFloor) (checkpointState, TrustedCheckpoint, error) {
	wire, err := file.Read()
	if err != nil {
		return checkpointState{}, TrustedCheckpoint{}, err
	}
	var record checkpointState
	if json.Unmarshal(wire, &record) != nil ||
		record.Version != checkpointStateVersion || len(record.Ancestors) > maxCheckpointAncestors {
		return checkpointState{}, TrustedCheckpoint{}, ErrCheckpointStore
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(wire, canonical) {
		return checkpointState{}, TrustedCheckpoint{}, ErrCheckpointStore
	}
	if record.Floor != expected {
		return checkpointState{}, TrustedCheckpoint{}, ErrCheckpointContinuity
	}
	head, err := s.pin.Restore(record.Note, expected)
	if err != nil {
		return checkpointState{}, TrustedCheckpoint{}, err
	}
	if err := verifyCheckpointAncestors(head.floor, record.Ancestors); err != nil {
		return checkpointState{}, TrustedCheckpoint{}, err
	}
	return record, head, nil
}

func verifyCheckpointAncestors(head CheckpointFloor, ancestors []checkpointAncestor) error {
	next := head
	for _, edge := range ancestors {
		if edge.Reference.TreeSize == 0 || edge.Reference.TreeSize >= next.TreeSize ||
			len(edge.Proof) == 0 || len(edge.Proof) > 32*maxCheckpointConsistencyHashes || len(edge.Proof)%32 != 0 {
			return ErrCheckpointStore
		}
		var proof [][32]byte
		for offset := 0; offset < len(edge.Proof); offset += 32 {
			proof = append(proof, [32]byte(edge.Proof[offset:offset+32]))
		}
		old := CheckpointFloor{TreeSize: edge.Reference.TreeSize, RootHash: edge.Reference.RootHash}
		if !verifyConsistency(old, next, proof) {
			return ErrCheckpointStore
		}
		next = old
	}
	return nil
}
