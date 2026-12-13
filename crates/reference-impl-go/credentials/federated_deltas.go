package credentials

import (
	"cmp"
	"errors"
	"fmt"
	"slices"

	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
)

const maxPresentedDeltas = 32

var ErrDeltaRevoked = errors.New("capability delta is revoked")

type referencedDelta struct {
	evidence FederatedEvidence
	ref      transparency.CheckpointReference
}

func (p FederatedMemberPolicy) applyDeltas(scopes []string, evidence []referencedDelta, member *MemberClaim,
	issuer KeySet, nowMS uint64) ([]string, error) {
	deltas := make([]*CapabilityDeltaClaim, 0, len(evidence))
	for i, item := range evidence {
		delta, err := verifyLoggedDelta(item, member, issuer, p.LogID, nowMS)
		if err != nil {
			return nil, fmt.Errorf("capability delta %d: %w", i, err)
		}
		deltas = append(deltas, delta)
	}
	slices.SortStableFunc(deltas, func(a, b *CapabilityDeltaClaim) int {
		return cmp.Compare(a.ValidFrom, b.ValidFrom)
	})
	for _, delta := range deltas {
		for _, scope := range delta.Added {
			if !slices.Contains(scopes, scope) {
				scopes = append(scopes, scope)
			}
		}
		scopes = slices.DeleteFunc(scopes, func(scope string) bool {
			return slices.Contains(delta.Removed, scope)
		})
	}
	return scopes, nil
}

func verifyLoggedDelta(item referencedDelta, member *MemberClaim, issuer KeySet, logID [32]byte, nowMS uint64) (*CapabilityDeltaClaim, error) {
	logged, err := decodeLoggedHybrid44(item.evidence.Wire, maxCarrierCredential)
	if err != nil {
		return nil, err
	}
	delta, err := verifyDeltaEnvelope(logged.envelope, member.Issuer, issuer.Ed25519[:], issuer.MLDSA[:], member.ID, nowMS)
	if err != nil {
		return nil, err
	}
	revoked, err := item.evidence.Status.revokedWithKey(member.Issuer, delta.Status, issuer.Ed25519, nowMS)
	if err != nil {
		return nil, err
	}
	if revoked {
		return nil, ErrDeltaRevoked
	}
	if err := logged.verifyReceipt("capability-delta", nil, issuer, logID, item.ref); err != nil {
		return nil, err
	}
	return delta, nil
}
