//go:build linux || darwin

package credentials

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"

	"github.com/bobby/prudent-network/crates/reference-impl-go/internal/protectedfile"
	"github.com/bobby/prudent-network/crates/reference-impl-go/roughtime"
)

const (
	maxNebulaWithdrawalTargets = 65_536
	maxNebulaWithdrawalRefs    = 1 + maxPresentationLinks + maxPresentedDeltas + maxCarrierGroups
)

var ErrNebulaWithdrawalTargets = errors.New("invalid Nebula withdrawal target count or references")

type NebulaWithdrawalReference struct {
	Issuer string
	Status StatusReference
}

// RecordedNebulaTarget comes from the operator-protected record of previously
// verified enrollment for the supplied deployment and status history.
type RecordedNebulaTarget struct {
	Subject    [32]byte
	References []NebulaWithdrawalReference
}

// NebulaRemovalMarker identifies the inventory subject whose unexpired
// certificates must be withdrawn. It carries no receiver acknowledgement.
type NebulaRemovalMarker struct {
	Name        string `json:"name"`
	Deployment  string `json:"deployment"`
	RevokedAtMS uint64 `json:"revoked_at_ms"`
}

type NebulaReconciliation struct {
	Markers               []NebulaRemovalMarker
	UnavailableReferences int
}

// ReconcileNebulaWithdrawals checks one independently retained history floor
// for all targets. Only a signed revocation for an exact recorded reference can
// produce a marker. A signed revocation remains actionable after expiry.
func (s *StatusHistory) ReconcileNebulaWithdrawals(expected StatusHistoryFloor, deployment [32]byte,
	targets []RecordedNebulaTarget, now roughtime.Interval) (NebulaReconciliation, error) {
	if now.EarliestMS > now.LatestMS {
		return NebulaReconciliation{}, ErrTime
	}
	if len(targets) > maxNebulaWithdrawalTargets {
		return NebulaReconciliation{}, ErrNebulaWithdrawalTargets
	}
	for _, target := range targets {
		if len(target.References) == 0 || len(target.References) > maxNebulaWithdrawalRefs {
			return NebulaReconciliation{}, ErrNebulaWithdrawalTargets
		}
	}
	var result NebulaReconciliation
	revoked := make(map[[32]byte]struct{})
	err := s.file.WithLock(false, func(record *protectedfile.Record) error {
		state, err := readStatusHistory(record, expected)
		if err != nil {
			return err
		}
		if now.EarliestMS < state.meta.timeFloor {
			return ErrStatusRollback
		}
		observations := make(map[int]*StatusObservation)
		for _, target := range targets {
			for _, query := range target.References {
				observation := s.nebulaWithdrawalObservation(&state, observations, query)
				if observation == nil {
					result.UnavailableReferences++
					continue
				}
				isRevoked, err := observation.Revoked(query.Issuer, query.Status, observation.observedAtMS)
				if err != nil {
					result.UnavailableReferences++
					continue
				}
				if isRevoked {
					revoked[target.Subject] = struct{}{}
				}
			}
		}
		return nil
	})
	if err != nil {
		return NebulaReconciliation{}, err
	}
	deploymentName := hex.EncodeToString(deployment[:])
	for subject := range revoked {
		result.Markers = append(result.Markers, NebulaRemovalMarker{
			Name: nebulaInventorySubject(deployment, subject), Deployment: deploymentName, RevokedAtMS: now.LatestMS,
		})
	}
	slices.SortFunc(result.Markers, func(a, b NebulaRemovalMarker) int { return cmp.Compare(a.Name, b.Name) })
	return result, nil
}

func (s *StatusHistory) nebulaWithdrawalObservation(state *statusHistorySnapshot, observations map[int]*StatusObservation,
	query NebulaWithdrawalReference) *StatusObservation {
	if !validDID(query.Issuer) || !validText(query.Status.URL, maxURLBytes) {
		return nil
	}
	index, found := state.find(query.Issuer, query.Status)
	if !found {
		return nil
	}
	if observation, cached := observations[index]; cached {
		return observation
	}
	// Authenticate the bucket independently of any target's bit index.
	bucket := query.Status
	bucket.Index = 0
	observation, err := s.authenticate(state.rows[index], query.Issuer, bucket, state.meta.timeFloor)
	if err != nil {
		observations[index] = nil
		return nil
	}
	observations[index] = &observation
	return &observation
}

func nebulaInventorySubject(deployment, subject [32]byte) string {
	hash := sha256.New()
	hash.Write([]byte("prudent-nebula-certificate-name-v1\x00"))
	hash.Write(deployment[:])
	hash.Write(subject[:])
	return hex.EncodeToString(hash.Sum(nil))
}
