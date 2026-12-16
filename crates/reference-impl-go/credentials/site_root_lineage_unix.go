//go:build linux || darwin

package credentials

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"

	"github.com/bobby/prudent-network/crates/reference-impl-go/internal/protectedfile"
	"github.com/bobby/prudent-network/crates/reference-impl-go/roughtime"
	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
)

const (
	siteRootLineageFile      = "site-root-lineage"
	siteRootLineageLock      = ".site-root-lineage.lock"
	siteRootLineageMagic     = "PRL1"
	lineageGenesisOffset     = len(siteRootLineageMagic)
	lineageTimeOffset        = lineageGenesisOffset + 32
	lineageQuarantineOffset  = lineageTimeOffset + 8
	lineageConflictOffset    = lineageQuarantineOffset + 1
	siteRootLineageHeader    = lineageConflictOffset + 32
	maxSiteRootLineageEvents = 1024
	maxSiteRootLineageBytes  = siteRootLineageHeader + maxSiteRootLineageEvents*(2+maxRootTransitionClaim)
)

var (
	ErrSiteRootLineage     = errors.New("invalid protected Site root lineage")
	ErrSiteRootContinuity  = errors.New("Site root lineage differs from the independently retained floor")
	ErrSiteRootPredecessor = errors.New("Site root transition has no retained predecessor")
	ErrSiteRootQuarantined = errors.New("Site root lineage is quarantined")
	ErrSiteRootCapacity    = errors.New("Site root lineage is at its storage cap")
)

// SiteRootLineageFloor is copied to independently retained authenticated state.
// GenesisID binds the authority, ordered recovery policy and log pin.
// A quarantined floor includes the authenticated competing event ID.
type SiteRootLineageFloor struct {
	GenesisID, EventID [32]byte
	Epoch, TimeFloorMS uint64
	Quarantined        bool
	ConflictingEvent   [32]byte
}

type SiteRootCommitOutcome uint8

const (
	SiteRootAccepted SiteRootCommitOutcome = iota + 1
	SiteRootAlreadyAccepted
	SiteRootConflictQuarantined
)

// SiteRootLineage serializes and durably commits verified transitions.
type SiteRootLineage struct {
	file                *protectedfile.Store
	genesis             SiteRootAuthority
	genesisID, policyID [32]byte
}

func openSiteRootLineage(directory string, genesis SiteRootAuthority) (*SiteRootLineage, error) {
	policyID, err := genesis.pinnedRecoveryPolicyID()
	if err != nil || genesis.Epoch == 0 || !validDID(genesis.Issuer) ||
		genesis.LogOrigin == "" || len(genesis.LogOrigin) > 512 {
		return nil, ErrSiteRootLineage
	}
	epoch := binary.BigEndian.AppendUint64(nil, genesis.Epoch)
	hash := sha256.New()
	hash.Write([]byte("prudent-go-site-root-lineage-genesis-v1\x00"))
	for _, field := range [][]byte{[]byte(genesis.Issuer), genesis.Scope[:], epoch,
		genesis.PriorEvent[:], rootKeyBytes(genesis.Root), policyID[:], genesis.LogID[:], []byte(genesis.LogOrigin)} {
		hash.Write(binary.BigEndian.AppendUint64(nil, uint64(len(field))))
		hash.Write(field)
	}
	file, err := protectedfile.Open(directory, siteRootLineageFile, siteRootLineageLock, maxSiteRootLineageBytes)
	if err != nil {
		return nil, err
	}
	genesis.RecoveryKeys = slices.Clone(genesis.RecoveryKeys)
	return &SiteRootLineage{file: file, genesis: genesis, genesisID: [32]byte(hash.Sum(nil)), policyID: policyID}, nil
}

// InitializeSiteRootLineage provisions a new lineage in an existing private
// directory and returns its initial floor. It refuses to replace existing state.
func InitializeSiteRootLineage(directory string, genesis SiteRootAuthority) (SiteRootLineageFloor, error) {
	s, err := openSiteRootLineage(directory, genesis)
	if err != nil {
		return SiteRootLineageFloor{}, err
	}
	defer s.Close()
	wire := make([]byte, siteRootLineageHeader)
	copy(wire, siteRootLineageMagic)
	copy(wire[lineageGenesisOffset:lineageTimeOffset], s.genesisID[:])
	if err := s.file.Initialize(wire); err != nil {
		return SiteRootLineageFloor{}, err
	}
	return s.genesisFloor(), nil
}

// OpenSiteRootLineage opens existing state and requires the exact independent
// floor, including any quarantine marker.
func OpenSiteRootLineage(directory string, genesis SiteRootAuthority, expected SiteRootLineageFloor) (*SiteRootLineage, error) {
	s, err := openSiteRootLineage(directory, genesis)
	if err != nil {
		return nil, err
	}
	if err := s.file.WithLock(false, func(file *protectedfile.Record) error {
		_, err := s.read(file, expected)
		return err
	}); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *SiteRootLineage) Close() error {
	return s.file.Close()
}

func (s *SiteRootLineage) genesisFloor() SiteRootLineageFloor {
	return SiteRootLineageFloor{GenesisID: s.genesisID, Epoch: s.genesis.Epoch, EventID: s.genesis.PriorEvent}
}

type rootLineageHistory struct {
	wire                []byte
	floor               SiteRootLineageFloor
	head, predecessor   SiteRootAuthority
	found, hasSuccessor bool
	successorEvent      [32]byte
}

func (s *SiteRootLineage) read(file *protectedfile.Record, expected SiteRootLineageFloor) (rootLineageHistory, error) {
	return s.readFor(file, expected, 0, [32]byte{})
}

func (s *SiteRootLineage) readFor(file *protectedfile.Record, expected SiteRootLineageFloor,
	epoch uint64, event [32]byte) (rootLineageHistory, error) {
	wire, err := file.Read()
	if err != nil {
		return rootLineageHistory{}, err
	}
	if len(wire) < siteRootLineageHeader || string(wire[:lineageGenesisOffset]) != siteRootLineageMagic ||
		[32]byte(wire[lineageGenesisOffset:lineageTimeOffset]) != s.genesisID || wire[lineageQuarantineOffset] > 1 {
		return rootLineageHistory{}, ErrSiteRootLineage
	}
	h := rootLineageHistory{wire: wire, floor: s.genesisFloor(), head: s.genesis}
	h.floor.TimeFloorMS = binary.BigEndian.Uint64(wire[lineageTimeOffset:lineageQuarantineOffset])
	h.floor.Quarantined = wire[lineageQuarantineOffset] == 1
	h.floor.ConflictingEvent = [32]byte(wire[lineageConflictOffset:siteRootLineageHeader])
	if !h.floor.Quarantined && h.floor.ConflictingEvent != ([32]byte{}) {
		return rootLineageHistory{}, ErrSiteRootLineage
	}
	tail := wire[siteRootLineageHeader:]
	for count := 0; len(tail) != 0; count++ {
		if count >= maxSiteRootLineageEvents || len(tail) < 2 {
			return rootLineageHistory{}, ErrSiteRootLineage
		}
		size := int(binary.BigEndian.Uint16(tail))
		tail = tail[2:]
		if size == 0 || size > maxRootTransitionClaim || size > len(tail) {
			return rootLineageHistory{}, ErrSiteRootLineage
		}
		payload := tail[:size]
		tail = tail[size:]
		claim, err := DecodeSiteRootTransition(payload)
		if err != nil || claim.Issuer != h.head.Issuer || claim.Scope != h.head.Scope ||
			claim.PolicyID != s.policyID || claim.PriorEpoch != h.head.Epoch ||
			claim.PriorEvent != h.head.PriorEvent {
			return rootLineageHistory{}, ErrSiteRootLineage
		}
		id := rootEvent(payload)
		if h.head.Epoch == epoch && h.head.PriorEvent == event {
			h.predecessor, h.found, h.hasSuccessor, h.successorEvent = h.head, true, true, id
		}
		h.head.Epoch, h.head.PriorEvent, h.head.Root = claim.SuccessorEpoch, id, claim.Successor
	}
	if h.head.Epoch == epoch && h.head.PriorEvent == event {
		h.predecessor, h.found = h.head, true
	}
	h.floor.Epoch, h.floor.EventID = h.head.Epoch, h.head.PriorEvent
	if h.floor != expected {
		return rootLineageHistory{}, ErrSiteRootContinuity
	}
	return h, nil
}

// ActiveAuthority exposes only the verified head. Callers retain the resulting
// floor of a commit independently before using it here.
func (s *SiteRootLineage) ActiveAuthority(expected SiteRootLineageFloor) (SiteRootAuthority, error) {
	var authority SiteRootAuthority
	err := s.file.WithLock(false, func(file *protectedfile.Record) error {
		h, err := s.read(file, expected)
		if err != nil {
			return err
		}
		if h.floor.Quarantined {
			return ErrSiteRootQuarantined
		}
		authority = h.head
		authority.RecoveryKeys = slices.Clone(authority.RecoveryKeys)
		return nil
	})
	return authority, err
}

// NewMembershipVerifierFromSiteRootLineage binds authorization to the exact
// independently retained Site root floor and its status signing key. After
// committing a transition, callers provision the new status pin and rebuild
// the verifier with the newly retained floor.
func NewMembershipVerifierFromSiteRootLineage(lineage *SiteRootLineage, floor SiteRootLineageFloor,
	status *StatusHistory) (*MembershipVerifier, error) {
	if lineage == nil || status == nil {
		return nil, ErrMembershipPolicy
	}
	active, err := lineage.ActiveAuthority(floor)
	if err != nil {
		return nil, err
	}
	if key, pinned := status.pins[active.Issuer]; !pinned || key != active.Root.Ed25519 {
		return nil, ErrStatusReference
	}
	verifier, err := NewMembershipVerifier(map[string]KeySet{active.Issuer: active.Root},
		CredentialLogPin{ID: active.LogID, Origin: active.LogOrigin})
	if err != nil {
		return nil, err
	}
	verifier.checkRoot = func(nowMS uint64) error {
		if nowMS < floor.TimeFloorMS {
			return ErrTime
		}
		_, err := lineage.ActiveAuthority(floor)
		return err
	}
	return verifier, nil
}

// VerifyAndCommit accepts a trusted point clock as a zero-width interval.
func (s *SiteRootLineage) VerifyAndCommit(expected SiteRootLineageFloor, wire []byte,
	checkpoints *transparency.CheckpointStore, checkpointFloor transparency.CheckpointFloor,
	clock func() (uint64, error)) (SiteRootCommitOutcome, SiteRootLineageFloor, error) {
	if clock == nil {
		return 0, SiteRootLineageFloor{}, ErrSiteRootLineage
	}
	return s.VerifyAndCommitWithTime(expected, wire, checkpoints, checkpointFloor, func() (roughtime.Interval, error) {
		now, err := clock()
		return roughtime.Interval{EarliestMS: now, LatestMS: now}, err
	})
}

// VerifyAndCommitWithTime checks both trusted bounds before verification and
// again under the write lock before committing the lower time bound. A valid
// competing successor quarantines the lineage.
func (s *SiteRootLineage) VerifyAndCommitWithTime(expected SiteRootLineageFloor, wire []byte,
	checkpoints *transparency.CheckpointStore, checkpointFloor transparency.CheckpointFloor,
	clock func() (roughtime.Interval, error)) (SiteRootCommitOutcome, SiteRootLineageFloor, error) {
	if checkpoints == nil || clock == nil {
		return 0, SiteRootLineageFloor{}, ErrSiteRootLineage
	}
	decoded, err := decodeSiteRootProofs(wire)
	if err != nil {
		return 0, SiteRootLineageFloor{}, err
	}
	claim := decoded.claim
	reference := decoded.successor.reference()
	var outcome SiteRootCommitOutcome
	var floor SiteRootLineageFloor
	err = s.file.WithLock(true, func(file *protectedfile.Record) error {
		h, err := s.readFor(file, expected, claim.PriorEpoch, claim.PriorEvent)
		if err != nil {
			return err
		}
		if h.floor.Quarantined {
			return ErrSiteRootQuarantined
		}
		if !h.found {
			return ErrSiteRootPredecessor
		}
		receipt, err := checkpoints.Receipt(checkpointFloor, reference)
		if err != nil {
			return err
		}
		now, err := clock()
		if err != nil {
			return err
		}
		if now.EarliestMS < h.floor.TimeFloorMS || now.EarliestMS > now.LatestMS ||
			now.LatestMS >= claim.ValidUntilMS || !receipt.ValidAt(now.LatestMS) {
			return ErrTime
		}
		if _, err := decoded.verifyReceipt(h.predecessor, receipt, now.EarliestMS); err != nil {
			return err
		}
		id := rootEvent(decoded.successor.envelope.Payload)
		// Recheck the trusted time after proof verification before committing.
		finalTime, err := clock()
		if err != nil {
			return err
		}
		if finalTime.EarliestMS > finalTime.LatestMS || finalTime.EarliestMS < now.EarliestMS ||
			finalTime.LatestMS < now.LatestMS || finalTime.LatestMS >= claim.ValidUntilMS ||
			!receipt.ValidAt(finalTime.LatestMS) {
			return ErrTime
		}
		if h.hasSuccessor && h.successorEvent == id {
			outcome, floor = SiteRootAlreadyAccepted, h.floor
			return nil
		}
		if !h.hasSuccessor && h.head.Epoch-s.genesis.Epoch >= maxSiteRootLineageEvents {
			return ErrSiteRootCapacity
		}
		binary.BigEndian.PutUint64(h.wire[lineageTimeOffset:lineageQuarantineOffset], finalTime.EarliestMS)
		h.floor.TimeFloorMS = finalTime.EarliestMS
		if h.hasSuccessor {
			h.wire[lineageQuarantineOffset] = 1
			copy(h.wire[lineageConflictOffset:siteRootLineageHeader], id[:])
			h.floor.Quarantined, h.floor.ConflictingEvent = true, id
			outcome = SiteRootConflictQuarantined
		} else {
			payload := decoded.successor.envelope.Payload
			h.wire = binary.BigEndian.AppendUint16(h.wire, uint16(len(payload)))
			h.wire = append(h.wire, payload...)
			h.floor.Epoch, h.floor.EventID = claim.SuccessorEpoch, id
			outcome = SiteRootAccepted
		}
		if err := file.Write(h.wire); err != nil {
			return err
		}
		floor = h.floor
		return nil
	})
	if err != nil {
		return 0, SiteRootLineageFloor{}, err
	}
	return outcome, floor, nil
}
