package credentials

import (
	"errors"
	"fmt"
	"slices"

	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
)

var (
	ErrFederatedStatusRevoked = errors.New("member or Federation Group is revoked")
	ErrTransitivity           = errors.New("no authenticated Federation Group covers the delegation path")
)

// FederatedEvidence holds a logged member, Capability Delta, or Federation
// Group and its authenticated status and log references.
type FederatedEvidence = LoggedDelegation

// FederatedMemberPolicy is independently pinned. The delegation path starts
// at Anchor, and each Federation Group administrator must be in Roots.
type FederatedMemberPolicy struct {
	Anchor string
	Roots  map[string]KeySet
	LogID  [32]byte
}

// FederatedMember describes the verified claim and its effective scopes at
// the supplied decision time. Application proof of possession is separate.
type FederatedMember struct {
	Claim        *MemberClaim
	Capabilities []string
}

// Verify checks a delegated member, its authority path, and all presented
// Group evidence. A single Group administered by the anchor must cover every
// Site in a multi-hop path. Deltas are applied before both scope ceilings.
func (p FederatedMemberPolicy) Verify(member FederatedEvidence, chain []LoggedDelegation,
	deltas, groups []FederatedEvidence, nowMS uint64) (FederatedMember, error) {
	if len(chain) == 0 || len(chain) > maxPresentationLinks ||
		len(deltas) > maxPresentedDeltas || len(groups) > maxCarrierGroups ||
		len(member.Wire) > maxCarrierCredential {
		return FederatedMember{}, errCarrierBounds
	}
	total := len(member.Wire)
	for _, collection := range [][]FederatedEvidence{chain, deltas, groups} {
		for _, evidence := range collection {
			if len(evidence.Wire) > maxCarrierCredential {
				return FederatedMember{}, errCarrierBounds
			}
			total += len(evidence.Wire)
		}
	}
	if total > maxCarrierBytes {
		return FederatedMember{}, errCarrierBounds
	}

	root, ok := p.Roots[p.Anchor]
	if !ok {
		return FederatedMember{}, ErrIssuer
	}
	path, err := VerifyLoggedDelegation(chain, p.Anchor, root, p.LogID, nowMS)
	if err != nil {
		return FederatedMember{}, err
	}
	if !p.acceptsCheckpoint(member.Checkpoint, nowMS) {
		return FederatedMember{}, ErrLoggedReceipt
	}
	deltaRefs := make([]referencedDelta, len(deltas))
	for i, delta := range deltas {
		if !p.acceptsCheckpoint(delta.Checkpoint, nowMS) {
			return FederatedMember{}, fmt.Errorf("capability delta %d: %w", i, ErrLoggedReceipt)
		}
		deltaRefs[i] = referencedDelta{delta, delta.Checkpoint.Reference()}
	}
	refs := make([]transparency.CheckpointReference, len(groups))
	for i, group := range groups {
		if !p.acceptsCheckpoint(group.Checkpoint, nowMS) {
			return FederatedMember{}, fmt.Errorf("Federation Group %d: %w", i, ErrLoggedReceipt)
		}
		refs[i] = group.Checkpoint.Reference()
	}
	return p.verifyEvidence(member, member.Checkpoint.Reference(), path, deltaRefs, groups, refs, nowMS)
}

func (p FederatedMemberPolicy) acceptsCheckpoint(checkpoint transparency.CheckpointReceipt, nowMS uint64) bool {
	return checkpoint.ValidAt(nowMS) && checkpoint.HeadFloor().LogID == p.LogID
}

func (p FederatedMemberPolicy) verifyEvidence(member FederatedEvidence, ref transparency.CheckpointReference,
	path VerifiedDelegation, deltas []referencedDelta, groups []FederatedEvidence, groupRefs []transparency.CheckpointReference,
	nowMS uint64) (FederatedMember, error) {
	issuer := path.Sites[len(path.Sites)-1]
	if _, directlyTrusted := p.Roots[issuer]; directlyTrusted {
		return FederatedMember{}, ErrIssuer
	}
	claim, err := verifyLoggedMember(member.Wire, issuer, path.TailKeys, p.LogID, ref, nowMS)
	if err != nil {
		return FederatedMember{}, err
	}
	if err := checkFederatedStatus(member.Status, issuer, claim.Status, path.TailKeys.Ed25519, nowMS); err != nil {
		return FederatedMember{}, err
	}

	allowed := restrictScope(slices.Clone(path.Capabilities), claim.Capabilities)
	allowed, err = p.applyDeltas(allowed, deltas, claim, path.TailKeys, nowMS)
	if err != nil {
		return FederatedMember{}, err
	}
	allowed = restrictScope(allowed, path.Capabilities)
	transitive := len(path.Sites) <= 2
	for i, evidence := range groups {
		group, err := p.verifyGroup(evidence, groupRefs[i], nowMS)
		if err != nil {
			return FederatedMember{}, fmt.Errorf("Federation Group %d: %w", i, err)
		}
		if group.Issuer == p.Anchor && containsPath(group.MemberSites, path.Sites) {
			transitive = true
		}
		if slices.Contains(group.MemberSites, issuer) {
			allowed = restrictScope(allowed, group.Capabilities)
		}
	}
	if !transitive {
		return FederatedMember{}, ErrTransitivity
	}
	return FederatedMember{Claim: claim, Capabilities: allowed}, nil
}

func (p FederatedMemberPolicy) verifyGroup(evidence FederatedEvidence, ref transparency.CheckpointReference,
	nowMS uint64) (*FederationGroupClaim, error) {
	logged, err := decodeLoggedHybrid44(evidence.Wire, maxCarrierCredential)
	if err != nil {
		return nil, err
	}
	group, err := DecodeFederationGroupClaim(logged.envelope.Payload)
	if err != nil {
		return nil, err
	}
	admin, trusted := p.Roots[group.Issuer]
	if !trusted {
		return nil, ErrIssuer
	}
	if nowMS < group.ValidFrom || nowMS >= group.ValidUntil {
		return nil, ErrTime
	}
	if err := logged.envelope.Verify("federation-group", nil, admin.Ed25519[:], admin.MLDSA[:]); err != nil {
		return nil, err
	}
	if err := checkFederatedStatus(evidence.Status, group.Issuer, group.Status, admin.Ed25519, nowMS); err != nil {
		return nil, err
	}
	if err := logged.verifyReceipt("federation-group", nil, admin, p.LogID, ref); err != nil {
		return nil, err
	}
	return group, nil
}

func checkFederatedStatus(status StatusObservation, issuer string, ref StatusReference, key [32]byte, nowMS uint64) error {
	revoked, err := status.revokedWithKey(issuer, ref, key, nowMS)
	if err != nil {
		return err
	}
	if revoked {
		return ErrFederatedStatusRevoked
	}
	return nil
}

func containsPath(members, sites []string) bool {
	for _, site := range sites {
		if !slices.Contains(members, site) {
			return false
		}
	}
	return true
}

func restrictScope(scopes, limit []string) []string {
	return slices.DeleteFunc(scopes, func(scope string) bool {
		return !slices.Contains(limit, scope)
	})
}
