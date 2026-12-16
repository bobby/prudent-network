//go:build linux || darwin

package credentials

import (
	"crypto/subtle"
	"errors"
	"fmt"

	"github.com/bobby/prudent-network/crates/reference-impl-go/internal/protectedfile"
	"github.com/bobby/prudent-network/crates/reference-impl-go/roughtime"
	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
)

var ErrMembershipContext = errors.New("membership was authenticated under a different verifier")

// ReaffirmationLiveness gives a credential-bound liveness deadline from the
// verifier's retained local status. This result grants no scopes.
type ReaffirmationLiveness struct {
	Claim        ReaffirmationClaim
	ValidUntilMS uint64
}

// VerifyReaffirmationLiveness checks a signed RAC against this verifier's
// earlier membership decision and a single exact retained status snapshot.
// The caller supplies trusted current time and the independently held floor.
// The clock and the original evidence bound must still allow the decision.
func (v *MembershipVerifier) VerifyReaffirmationLiveness(wire []byte, member VerifiedMembership,
	expectedSite string, history *StatusHistory, floor StatusHistoryFloor, nowMS uint64) (ReaffirmationLiveness, error) {
	if v == nil || member.verifier != v || member.statusStoreID == ([32]byte{}) ||
		member.statusStoreID != floor.StoreID {
		return ReaffirmationLiveness{}, ErrMembershipContext
	}
	if v.audience == nil || history == nil || len(member.status) == 0 {
		return ReaffirmationLiveness{}, ErrMembershipPolicy
	}
	if err := member.CheckTime(nowMS); err != nil {
		return ReaffirmationLiveness{}, err
	}
	binding := member.reaffirmation
	root, ok := v.roots[expectedSite]
	if !ok {
		return ReaffirmationLiveness{}, ErrReaffirmationSite
	}
	claim, err := verifyReaffirmation(wire, expectedSite, root.Ed25519[:], nowMS, v.audienceBinding())
	if err != nil {
		return ReaffirmationLiveness{}, err
	}
	if claim.MemberID != binding.memberID || subtle.ConstantTimeCompare(claim.CredentialDigest[:], binding.digest[:]) != 1 {
		return ReaffirmationLiveness{}, ErrCredentialReference
	}
	deadline, err := history.membershipCeiling(floor, member.status, nowMS, min(binding.until, claim.ValidUntil))
	if err != nil {
		return ReaffirmationLiveness{}, err
	}
	if err := v.checkActiveRoot(nowMS); err != nil {
		return ReaffirmationLiveness{}, err
	}
	return ReaffirmationLiveness{Claim: *claim, ValidUntilMS: deadline}, nil
}

// VerifyReaffirmationLivenessWithTime checks the entire trusted interval
// before returning retained liveness. The exclusive deadline cannot be
// extended by a later clock reading or a status refresh.
func (v *MembershipVerifier) VerifyReaffirmationLivenessWithTime(wire []byte, member VerifiedMembership,
	expectedSite string, history *StatusHistory, floor StatusHistoryFloor,
	clock func() (roughtime.Interval, error)) (ReaffirmationLiveness, error) {
	if clock == nil {
		return ReaffirmationLiveness{}, ErrTime
	}
	start, err := clock()
	if err != nil {
		return ReaffirmationLiveness{}, err
	}
	if start.EarliestMS > start.LatestMS {
		return ReaffirmationLiveness{}, ErrTime
	}
	live, err := v.VerifyReaffirmationLiveness(wire, member, expectedSite, history, floor, start.EarliestMS)
	if err != nil {
		return ReaffirmationLiveness{}, err
	}
	now, err := clock()
	if err != nil {
		return ReaffirmationLiveness{}, err
	}
	if now.EarliestMS < start.EarliestMS || now.LatestMS < start.LatestMS ||
		now.EarliestMS > now.LatestMS || now.LatestMS >= live.ValidUntilMS {
		return ReaffirmationLiveness{}, ErrTime
	}
	if err := member.CheckTime(now.EarliestMS); err != nil {
		return ReaffirmationLiveness{}, err
	}
	return live, nil
}

// MembershipSources creates sources for one exact status floor. Membership
// authenticated with these sources can later be checked against a newer floor
// in the same status namespace.
func (s *StatusHistory) MembershipSources(expected StatusHistoryFloor,
	receipt func(transparency.CheckpointReference) (transparency.CheckpointReceipt, error),
) MembershipSources {
	return MembershipSources{
		receipt: receipt,
		status: func(issuer string, ref StatusReference, nowMS uint64) (StatusObservation, error) {
			if s == nil {
				return StatusObservation{}, ErrMembershipPolicy
			}
			return s.CurrentObservation(expected, issuer, ref, nowMS)
		},
		statusStoreID: expected.StoreID,
	}
}

func (s *StatusHistory) membershipCeiling(expected StatusHistoryFloor, refs []membershipStatusReference,
	nowMS, deadline uint64) (uint64, error) {
	err := s.file.WithLock(false, func(record *protectedfile.Record) error {
		state, err := readStatusHistory(record, expected)
		if err != nil {
			return err
		}
		if nowMS < state.meta.timeFloor {
			return ErrStatusRollback
		}
		for i, query := range refs {
			position, found := state.find(query.issuer, query.ref)
			if !found {
				return fmt.Errorf("status evidence %d: %w", i, ErrStatusHistoryMissing)
			}
			observation, err := s.authenticate(state.rows[position], query.issuer, query.ref, state.meta.timeFloor)
			if err != nil {
				return fmt.Errorf("status evidence %d: %w", i, err)
			}
			if observation.key != query.key {
				return fmt.Errorf("status evidence %d: %w", i, ErrStatusReference)
			}
			revoked, err := observation.Revoked(query.issuer, query.ref, observation.observedAtMS)
			if err != nil {
				return fmt.Errorf("status evidence %d: %w", i, err)
			}
			if revoked {
				return fmt.Errorf("status evidence %d: %w", i, ErrStatusKnownRevoked)
			}
			deadline = min(deadline, observation.claim.ValidUntilMS)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if nowMS >= deadline {
		return 0, ErrTime
	}
	return deadline, nil
}
