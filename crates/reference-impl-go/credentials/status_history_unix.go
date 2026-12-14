//go:build linux || darwin

package credentials

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"maps"
	"slices"

	"github.com/bobby/prudent-network/crates/reference-impl-go/internal/protectedfile"
	"github.com/bobby/prudent-network/crates/reference-impl-go/roughtime"
)

var (
	ErrStatusHistoryContinuity = errors.New("status history differs from the independently retained floor")
	ErrStatusHistoryMissing    = errors.New("no retained observation for the status reference")
	ErrStatusHistoryCapacity   = errors.New("status history is at its storage cap")
	ErrStatusKnownRevoked      = errors.New("credential is revoked in retained status history")
)

const (
	statusHistoryFile = "status-history.cbor"
	statusHistoryLock = ".status-history.lock"
)

// StatusHistoryFloor must be retained independently in authenticated operator
// state. Digest covers the complete snapshot, including the namespace, time
// floor, signed observations and order of rows.
type StatusHistoryFloor struct {
	StoreID, Digest [32]byte
	TimeFloorMS     uint64
}

type StatusHistory struct {
	file *protectedfile.Store
	pins map[string][32]byte
}

type statusHistoryRow struct {
	identity, record []byte
}

type statusHistorySnapshot struct {
	meta statusHistoryMetadata
	rows []statusHistoryRow
}

func (s statusHistorySnapshot) encode() ([]byte, error) {
	wire := appendHead(nil, 4, 2)
	wire = appendBytes(wire, s.meta.encode())
	wire = appendHead(wire, 4, uint64(len(s.rows)))
	for _, row := range s.rows {
		wire = appendHead(wire, 4, 2)
		wire = appendBytes(wire, row.identity)
		wire = appendBytes(wire, row.record)
		if len(wire) > maxStatusHistoryFile {
			return nil, ErrStatusHistoryCapacity
		}
	}
	return wire, nil
}

func (s statusHistorySnapshot) floor(wire []byte) StatusHistoryFloor {
	return StatusHistoryFloor{StoreID: s.meta.id, Digest: sha256.Sum256(wire), TimeFloorMS: s.meta.timeFloor}
}

func readStatusHistory(file *protectedfile.Record, expected StatusHistoryFloor) (statusHistorySnapshot, error) {
	wire, err := file.Read()
	if err != nil {
		return statusHistorySnapshot{}, err
	}
	if sha256.Sum256(wire) != expected.Digest {
		return statusHistorySnapshot{}, ErrStatusHistoryContinuity
	}
	r := claimReader{wire: wire}
	r.exact(4, 2, "status history")
	meta, err := decodeStatusHistoryMetadata(r.byteString(maxStatusHistoryMetadata, "metadata"))
	if err != nil {
		return statusHistorySnapshot{}, err
	}
	if meta.id != expected.StoreID || meta.timeFloor != expected.TimeFloorMS {
		return statusHistorySnapshot{}, ErrStatusHistoryContinuity
	}
	r.exact(4, uint64(meta.count), "status observations")
	out := statusHistorySnapshot{meta: meta}
	var last []byte
	for range meta.count {
		r.exact(4, 2, "status row")
		row := statusHistoryRow{
			identity: r.byteString(maxStatusHistoryIdentity, "identity"),
			record:   r.byteString(maxStatusHistoryRecord, "observation"),
		}
		if bytes.Compare(last, row.identity) >= 0 {
			return statusHistorySnapshot{}, ErrStatusHistory
		}
		last = row.identity
		out.rows = append(out.rows, row)
	}
	return out, r.finish()
}

func (s *statusHistorySnapshot) find(issuer string, reference StatusReference) (int, bool) {
	identity := statusHistoryIdentity(issuer, reference)
	return slices.BinarySearchFunc(s.rows, identity, func(row statusHistoryRow, wanted []byte) int {
		return bytes.Compare(row.identity, wanted)
	})
}

// InitializeStatusHistory creates an empty history in an existing private
// directory. It refuses to replace any existing history.
func InitializeStatusHistory(directory string, storeID [32]byte) (StatusHistoryFloor, error) {
	if storeID == ([32]byte{}) {
		return StatusHistoryFloor{}, ErrStatusHistory
	}
	file, err := protectedfile.Open(directory, statusHistoryFile, statusHistoryLock, maxStatusHistoryFile)
	if err != nil {
		return StatusHistoryFloor{}, err
	}
	defer file.Close()
	state := statusHistorySnapshot{meta: statusHistoryMetadata{id: storeID}}
	wire, err := state.encode()
	if err != nil {
		return StatusHistoryFloor{}, err
	}
	if err := file.Initialize(wire); err != nil {
		return StatusHistoryFloor{}, err
	}
	return state.floor(wire), nil
}

// OpenStatusHistory validates the exact floor, all retained signatures,
// identities, and accounting. Later operations validate the exact floor and
// reauthenticate the selected row. Pins are independently configured.
func OpenStatusHistory(directory string, pins map[string][32]byte, expected StatusHistoryFloor) (*StatusHistory, error) {
	if len(pins) > maxStatusHistoryBuckets {
		return nil, ErrStatusHistoryCapacity
	}
	for issuer := range pins {
		if !validDID(issuer) {
			return nil, ErrStatusReference
		}
	}
	file, err := protectedfile.Open(directory, statusHistoryFile, statusHistoryLock, maxStatusHistoryFile)
	if err != nil {
		return nil, err
	}
	h := &StatusHistory{file: file, pins: maps.Clone(pins)}
	err = file.WithLock(false, func(record *protectedfile.Record) error {
		state, err := readStatusHistory(record, expected)
		if err != nil {
			return err
		}
		var inflated uint32
		for _, row := range state.rows {
			issuer, ref, err := decodeStatusHistoryIdentity(row.identity)
			if err != nil {
				return err
			}
			observation, err := h.authenticate(row, issuer, ref, state.meta.timeFloor)
			if err != nil {
				return err
			}
			inflated += uint32(len(observation.bits))
			if inflated > state.meta.inflated {
				return ErrStatusHistory
			}
		}
		if inflated != state.meta.inflated {
			return ErrStatusHistory
		}
		return nil
	})
	if err != nil {
		h.Close()
		return nil, err
	}
	return h, nil
}

func (s *StatusHistory) Close() error {
	return s.file.Close()
}

func (s *StatusHistory) authenticate(row statusHistoryRow, issuer string, ref StatusReference, floor uint64) (StatusObservation, error) {
	retained, err := decodeStatusHistoryRecord(row.record)
	if err != nil {
		return StatusObservation{}, err
	}
	key, ok := s.pins[issuer]
	if !ok || key != retained.key || retained.observedAt > floor {
		return StatusObservation{}, ErrStatusHistory
	}
	return VerifyStatusBucket(retained.envelope, issuer, ref, key, retained.observedAt, nil)
}

// Observe compares the exact independently retained floor, authenticates the
// publication and commits it under an exclusive lock. The caller retains the
// resulting floor before using the new history. nowMS comes from trusted time.
func (s *StatusHistory) Observe(expected StatusHistoryFloor, wire []byte, issuer string,
	ref StatusReference, nowMS uint64) (StatusHistoryFloor, error) {
	return s.ObserveAtInterval(expected, wire, issuer, ref, roughtime.Interval{EarliestMS: nowMS, LatestMS: nowMS})
}

// ObserveAtInterval checks both bounds before replacing the retained publication.
func (s *StatusHistory) ObserveAtInterval(expected StatusHistoryFloor, wire []byte, issuer string,
	ref StatusReference, now roughtime.Interval) (StatusHistoryFloor, error) {
	if now.EarliestMS > now.LatestMS {
		return StatusHistoryFloor{}, ErrTime
	}
	key, ok := s.pins[issuer]
	if !ok || !validText(ref.URL, maxURLBytes) {
		return StatusHistoryFloor{}, ErrStatusReference
	}
	var accepted StatusHistoryFloor
	err := s.file.WithLock(true, func(record *protectedfile.Record) error {
		state, err := readStatusHistory(record, expected)
		if err != nil {
			return err
		}
		if err := s.applyObservation(&state, wire, issuer, ref, key, now); err != nil {
			return err
		}
		snapshot, err := state.encode()
		if err != nil {
			return err
		}
		if err := record.Write(snapshot); err != nil {
			return err
		}
		accepted = state.floor(snapshot)
		return nil
	})
	return accepted, err
}

// applyObservation verifies the candidate before changing the loaded snapshot.
func (s *StatusHistory) applyObservation(state *statusHistorySnapshot, wire []byte, issuer string,
	ref StatusReference, key [32]byte, now roughtime.Interval) error {
	if now.EarliestMS < state.meta.timeFloor {
		return ErrStatusRollback
	}
	i, found := state.find(issuer, ref)
	var previous *StatusObservation
	if found {
		old, err := s.authenticate(state.rows[i], issuer, ref, state.meta.timeFloor)
		if err != nil {
			return err
		}
		previous = &old
	}
	next, err := VerifyStatusBucket(wire, issuer, ref, key, now.EarliestMS, previous)
	if err != nil {
		return err
	}
	if now.LatestMS >= next.claim.ValidUntilMS {
		return ErrTime
	}
	if !found && (len(state.rows) == maxStatusHistoryBuckets ||
		state.meta.inflated+uint32(len(next.bits)) > maxStatusHistoryInflated) {
		return ErrStatusHistoryCapacity
	}
	row := statusHistoryRow{statusHistoryIdentity(issuer, ref), encodeStatusHistoryRecord(key, now.EarliestMS, wire)}
	if found {
		state.rows[i] = row
	} else {
		state.rows = slices.Insert(state.rows, i, row)
		state.meta.count++
		state.meta.inflated += uint32(len(next.bits))
	}
	state.meta.timeFloor = now.EarliestMS
	return nil
}

// CurrentObservation resolves authenticated status at the exact retained floor.
// It returns only a fresh observation, for use as a membership status source.
func (s *StatusHistory) CurrentObservation(expected StatusHistoryFloor, issuer string,
	ref StatusReference, nowMS uint64) (StatusObservation, error) {
	return s.CurrentObservationAtInterval(expected, issuer, ref, roughtime.Interval{EarliestMS: nowMS, LatestMS: nowMS})
}

// CurrentObservationAtInterval returns authenticated status whose signed
// authority covers the entire interval. It does not update the history.
func (s *StatusHistory) CurrentObservationAtInterval(expected StatusHistoryFloor, issuer string,
	ref StatusReference, now roughtime.Interval) (StatusObservation, error) {
	if now.EarliestMS > now.LatestMS {
		return StatusObservation{}, ErrTime
	}
	observation, err := s.selected(expected, issuer, ref, now.EarliestMS)
	if err != nil {
		return StatusObservation{}, err
	}
	if _, err := observation.Revoked(issuer, ref, now.EarliestMS); err != nil {
		return StatusObservation{}, err
	}
	if now.LatestMS >= observation.claim.ValidUntilMS {
		return StatusObservation{}, ErrTime
	}
	return observation, nil
}

// RetainedCeiling denies a known revoked credential even after expiry. For
// a clear bit it returns only the original signed expiry. The caller must
// check current time against that ceiling before accepting a credential.
func (s *StatusHistory) RetainedCeiling(expected StatusHistoryFloor, issuer string, ref StatusReference,
	nowMS uint64) (uint64, error) {
	observation, err := s.selected(expected, issuer, ref, nowMS)
	if err != nil {
		return 0, err
	}
	revoked, err := observation.Revoked(issuer, ref, observation.observedAtMS)
	if err != nil {
		return 0, err
	}
	if revoked {
		return 0, ErrStatusKnownRevoked
	}
	return observation.claim.ValidUntilMS, nil
}

func (s *StatusHistory) selected(expected StatusHistoryFloor, issuer string, ref StatusReference,
	nowMS uint64) (StatusObservation, error) {
	if !validDID(issuer) || !validText(ref.URL, maxURLBytes) {
		return StatusObservation{}, ErrStatusReference
	}
	var observation StatusObservation
	err := s.file.WithLock(false, func(record *protectedfile.Record) error {
		state, err := readStatusHistory(record, expected)
		if err != nil {
			return err
		}
		if nowMS < state.meta.timeFloor {
			return ErrStatusRollback
		}
		i, found := state.find(issuer, ref)
		if !found {
			return ErrStatusHistoryMissing
		}
		observation, err = s.authenticate(state.rows[i], issuer, ref, state.meta.timeFloor)
		return err
	})
	return observation, err
}
