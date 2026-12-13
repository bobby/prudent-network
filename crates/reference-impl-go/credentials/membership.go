package credentials

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"slices"

	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
)

const maxPresentedDeltas = 32

var (
	ErrMembershipPolicy  = errors.New("invalid membership verification policy")
	ErrMembershipChain   = errors.New("membership chain does not connect a trusted root to the issuing Site")
	ErrMembershipGroup   = errors.New("federation group lacks a trusted administrator or required path coverage")
	ErrMembershipRevoked = errors.New("membership evidence is revoked")
)

// MembershipPolicy supplies caller-configured roots and access to authenticated
// local state. The sources should hold one exact retained floor per decision.
// A status observation is also checked against the chain's full Ed25519 key.
type MembershipPolicy struct {
	TrustedRoots map[string]KeySet
	Log          CredentialLogPin
	Receipt      func(transparency.CheckpointReference) (transparency.CheckpointReceipt, error)
	Status       func(issuer string, reference StatusReference, nowMS uint64) (StatusObservation, error)
}

// VerifiedMembership describes credential authority at the supplied decision
// time. A relying protocol must verify subject possession using its own proof
// before treating a peer as this member.
type VerifiedMembership struct {
	Member        MemberClaim
	Scopes        []string
	ValidUntilMS  uint64
	reaffirmation memberProofBinding
}

// VerifyMembership verifies a presentation's member, ordered federation path,
// groups and optional logged capability deltas. Every supplied item must have
// fresh status and a content-bound receipt under its authenticated issuer.
func VerifyMembership(wire []byte, deltas [][]byte, policy MembershipPolicy, nowMS uint64) (VerifiedMembership, error) {
	presentation, err := DecodePresentation(wire)
	if err != nil {
		return VerifiedMembership{}, err
	}
	if policy.Receipt == nil || policy.Status == nil || policy.Log.Origin == "" {
		return VerifiedMembership{}, ErrMembershipPolicy
	}
	if len(deltas) > maxPresentedDeltas {
		return VerifiedMembership{}, errCarrierBounds
	}
	total := len(presentation.Member)
	for _, entries := range [][][]byte{presentation.Chain, presentation.Groups, deltas} {
		for _, data := range entries {
			if len(data) > maxCarrierCredential {
				return VerifiedMembership{}, errCarrierBounds
			}
			total += len(data)
		}
	}
	if total > maxCarrierBytes {
		return VerifiedMembership{}, errCarrierBounds
	}
	logged, err := decodeLoggedHybrid44(presentation.Member, maxCarrierCredential)
	if err != nil {
		return VerifiedMembership{}, err
	}
	claim, err := DecodeMemberClaim(logged.envelope.Payload)
	if err != nil {
		return VerifiedMembership{}, err
	}
	decision := membershipDecision{policy: policy, now: nowMS, deadline: math.MaxUint64}
	authority, err := decision.walk(claim.Issuer, presentation.Chain)
	if err != nil {
		return VerifiedMembership{}, err
	}
	keys := authority.keys
	if err := verifyClaim(logged.envelope, "member-vc", authority.issuer, claim.Issuer,
		keys.Ed25519[:], keys.MLDSA[:], claim.ValidFrom, claim.ValidUntil, nowMS); err != nil {
		return VerifiedMembership{}, err
	}
	if err := decision.check(logged, "member-vc", claim.Issuer, keys, claim.Status, claim.ValidUntil); err != nil {
		return VerifiedMembership{}, fmt.Errorf("member evidence: %w", err)
	}
	scopes, err := decision.applyDeltas(claim, keys, deltas)
	if err != nil {
		return VerifiedMembership{}, err
	}
	if len(authority.sites) > 1 {
		scopes = withinScopes(scopes, authority.ceiling)
	}
	scopes, err = decision.applyGroups(authority.sites, claim.Issuer, scopes, presentation.Groups)
	if err != nil {
		return VerifiedMembership{}, err
	}
	slices.Sort(scopes)
	binding := memberProofBinding{
		memberID: claim.ID, digest: memberCredentialDigest(logged.wire), thumbprint: claim.Thumbprint, key: claim.Keys.Ed25519,
		from: nowMS, until: decision.deadline,
	}
	return VerifiedMembership{Member: *claim, Scopes: scopes, ValidUntilMS: decision.deadline, reaffirmation: binding}, nil
}

type membershipDecision struct {
	policy        MembershipPolicy
	now, deadline uint64
	head          transparency.CheckpointFloor
	haveHead      bool
}

func (d *membershipDecision) check(logged loggedHybrid44, purpose, issuer string, keys KeySet,
	ref StatusReference, expires uint64) error {
	receipt, err := d.policy.Receipt(logged.reference())
	if err != nil {
		return err
	}
	if err := logged.verifyReceipt(purpose, keys, d.policy.Log, receipt, d.now); err != nil {
		return err
	}
	if head := receipt.HeadFloor(); d.haveHead && head != d.head {
		return ErrCredentialReceipt
	} else {
		d.head, d.haveHead = head, true
	}
	status, err := d.policy.Status(issuer, ref, d.now)
	if err != nil {
		return err
	}
	if status.key != keys.Ed25519 {
		return ErrStatusReference
	}
	revoked, err := status.Revoked(issuer, ref, d.now)
	if err != nil {
		return err
	}
	if revoked {
		return ErrMembershipRevoked
	}
	deadline := min(expires, status.claim.ValidUntilMS, receipt.ExpiresAtMS())
	if d.now >= deadline {
		return ErrTime
	}
	d.deadline = min(d.deadline, deadline)
	return nil
}

type membershipAuthority struct {
	issuer         string
	keys           KeySet
	sites, ceiling []string
}

func (d *membershipDecision) walk(issuer string, chain [][]byte) (membershipAuthority, error) {
	if keys, direct := d.policy.TrustedRoots[issuer]; direct {
		if len(chain) != 0 {
			return membershipAuthority{}, ErrMembershipChain
		}
		return membershipAuthority{issuer: issuer, keys: keys, sites: []string{issuer}}, nil
	}
	if len(chain) == 0 {
		return membershipAuthority{}, ErrMembershipChain
	}
	var authority membershipAuthority
	for hop, wire := range chain {
		logged, err := decodeLoggedHybrid44(wire, maxCarrierCredential)
		if err != nil {
			return membershipAuthority{}, fmt.Errorf("link %d: %w", hop, err)
		}
		link, err := DecodeXSiteClaim(logged.envelope.Payload)
		if err != nil {
			return membershipAuthority{}, fmt.Errorf("link %d: %w", hop, err)
		}
		if hop == 0 {
			keys, trusted := d.policy.TrustedRoots[link.Issuer]
			if !trusted {
				return membershipAuthority{}, ErrMembershipChain
			}
			authority = membershipAuthority{issuer: link.Issuer, keys: keys, sites: []string{link.Issuer}}
		} else if err := link.CheckScopeCeiling(authority.ceiling); err != nil {
			return membershipAuthority{}, fmt.Errorf("link %d: %w", hop, err)
		}
		keys := authority.keys
		if link.Issuer != authority.issuer {
			return membershipAuthority{}, fmt.Errorf("link %d: %w", hop, ErrMembershipChain)
		}
		if err := verifyClaim(logged.envelope, "x-site-trust", authority.issuer, link.Issuer,
			keys.Ed25519[:], keys.MLDSA[:], link.ValidFrom, link.ValidUntil, d.now); err != nil {
			return membershipAuthority{}, fmt.Errorf("link %d: %w", hop, err)
		}
		if err := d.check(logged, "x-site-trust", link.Issuer, keys, link.Status, link.ValidUntil); err != nil {
			return membershipAuthority{}, fmt.Errorf("link %d: %w", hop, err)
		}
		authority.issuer, authority.keys = link.Subject, link.SubjectKeys
		authority.ceiling = link.Capabilities
		authority.sites = append(authority.sites, link.Subject)
	}
	if authority.issuer != issuer {
		return membershipAuthority{}, ErrMembershipChain
	}
	return authority, nil
}

func (d *membershipDecision) applyDeltas(member *MemberClaim, keys KeySet, deltas [][]byte) ([]string, error) {
	items := make([]*CapabilityDeltaClaim, 0, len(deltas))
	for i, wire := range deltas {
		logged, err := decodeLoggedHybrid44(wire, maxCarrierCredential)
		if err != nil {
			return nil, fmt.Errorf("delta %d: %w", i, err)
		}
		claim, err := verifyCapabilityDeltaEnvelope(logged.envelope, member.Issuer, keys.Ed25519[:], keys.MLDSA[:], member.ID, d.now)
		if err != nil {
			return nil, fmt.Errorf("delta %d: %w", i, err)
		}
		if err := d.check(logged, "capability-delta", claim.Issuer, keys, claim.Status, claim.ValidUntil); err != nil {
			return nil, fmt.Errorf("delta %d: %w", i, err)
		}
		items = append(items, claim)
	}
	slices.SortStableFunc(items, func(a, b *CapabilityDeltaClaim) int { return cmp.Compare(a.ValidFrom, b.ValidFrom) })
	set := make(map[string]struct{}, len(member.Capabilities))
	for _, scope := range member.Capabilities {
		set[scope] = struct{}{}
	}
	for _, item := range items {
		for _, scope := range item.Added {
			set[scope] = struct{}{}
		}
		for _, scope := range item.Removed {
			delete(set, scope)
		}
	}
	out := make([]string, 0, len(set))
	for scope := range set {
		out = append(out, scope)
	}
	return out, nil
}

func (d *membershipDecision) applyGroups(path []string, issuer string, scopes []string, groups [][]byte) ([]string, error) {
	pathAuthorized := len(path) <= 2
	for i, wire := range groups {
		logged, err := decodeLoggedHybrid44(wire, maxCarrierCredential)
		if err != nil {
			return nil, fmt.Errorf("group %d: %w", i, err)
		}
		group, err := DecodeFederationGroupClaim(logged.envelope.Payload)
		if err != nil {
			return nil, fmt.Errorf("group %d: %w", i, err)
		}
		keys, trusted := d.policy.TrustedRoots[group.Issuer]
		if !trusted {
			return nil, fmt.Errorf("group %d: %w", i, ErrMembershipGroup)
		}
		if err := verifyClaim(logged.envelope, "federation-group", group.Issuer, group.Issuer,
			keys.Ed25519[:], keys.MLDSA[:], group.ValidFrom, group.ValidUntil, d.now); err != nil {
			return nil, fmt.Errorf("group %d: %w", i, err)
		}
		if err := d.check(logged, "federation-group", group.Issuer, keys, group.Status, group.ValidUntil); err != nil {
			return nil, fmt.Errorf("group %d: %w", i, err)
		}
		if !pathAuthorized && group.Issuer == path[0] && allSitesInGroup(path, group.MemberSites) {
			pathAuthorized = true
		}
		if slices.Contains(group.MemberSites, issuer) {
			scopes = withinScopes(scopes, group.Capabilities)
		}
	}
	if !pathAuthorized {
		return nil, ErrMembershipGroup
	}
	return scopes, nil
}

func allSitesInGroup(path, members []string) bool {
	for _, site := range path {
		if !slices.Contains(members, site) {
			return false
		}
	}
	return true
}

func withinScopes(scopes, ceiling []string) []string {
	return slices.DeleteFunc(scopes, func(scope string) bool { return !slices.Contains(ceiling, scope) })
}
