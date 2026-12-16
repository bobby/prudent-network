package credentials

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"

	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
)

const (
	maxPresentedDeltas = 32
	maxMembershipRoots = 1024
)

var (
	ErrMembershipPolicy  = errors.New("invalid membership verification policy")
	ErrMembershipChain   = errors.New("membership chain does not connect a trusted root to the issuing Site")
	ErrMembershipGroup   = errors.New("federation group lacks a trusted administrator or required path coverage")
	ErrMembershipRevoked = errors.New("membership evidence is revoked")
	ErrChainPublication  = errors.New("federation link is absent from its current Site publication")
	ErrNoLivePublication = errors.New("federation admission requires at least one live publication")
)

// MembershipSources supplies authenticated local state for one decision.
// Use the same independently retained checkpoint and status floors throughout
// each decision.
type MembershipSources struct {
	receipt        func(transparency.CheckpointReference) (transparency.CheckpointReceipt, error)
	status         func(issuer string, reference StatusReference, nowMS uint64) (StatusObservation, error)
	statusStoreID  [32]byte
	maxStatusAgeMS uint64
}

// NewMembershipSources provides caller-supplied authenticated sources for a
// fresh decision. Use StatusHistory.MembershipSources if the decision must
// later support local-only RAC verification.
func NewMembershipSources(
	receipt func(transparency.CheckpointReference) (transparency.CheckpointReceipt, error),
	status func(string, StatusReference, uint64) (StatusObservation, error),
) MembershipSources {
	return MembershipSources{receipt: receipt, status: status}
}

// MembershipVerifier retains a private copy of the trust policy. Keep the
// same instance when verifying a RAC against an earlier membership decision.
type MembershipVerifier struct {
	roots     map[string]KeySet
	log       CredentialLogPin
	checkRoot func(uint64) error
	audience  *[32]byte
}

func NewMembershipVerifier(roots map[string]KeySet, log CredentialLogPin) (*MembershipVerifier, error) {
	if len(roots) == 0 || len(roots) > maxMembershipRoots || log.Origin == "" {
		return nil, ErrMembershipPolicy
	}
	for did := range roots {
		if !validDID(did) {
			return nil, ErrMembershipPolicy
		}
	}
	return &MembershipVerifier{roots: maps.Clone(roots), log: log}, nil
}

// WithAdmissionAudience selects the relying service's expected audience.
func (v *MembershipVerifier) WithAdmissionAudience(audience [32]byte) (*MembershipVerifier, error) {
	if v == nil || audience == [32]byte{} {
		return nil, ErrMembershipPolicy
	}
	scoped := *v
	scoped.audience = &audience
	return &scoped, nil
}

func (v *MembershipVerifier) audienceBinding() []byte {
	if v.audience == nil {
		return nil
	}
	return v.audience[:]
}

// VerifiedMembership describes credential authority at the supplied decision
// time. A relying protocol must verify subject possession using its own proof
// before treating a peer as this member.
type VerifiedMembership struct {
	Member        MemberClaim
	Scopes        []string
	ValidUntilMS  uint64
	reaffirmation memberProofBinding
	verifier      *MembershipVerifier
	status        []membershipStatusReference
	statusStoreID [32]byte
}

// CheckTime rechecks the verified evidence window and its bound Site root.
// It uses the retained deadline from verification and does not refresh status.
func (m VerifiedMembership) CheckTime(nowMS uint64) error {
	if m.verifier == nil || nowMS < m.reaffirmation.from || nowMS >= m.reaffirmation.until {
		return ErrTime
	}
	return m.verifier.checkActiveRoot(nowMS)
}

func (v *MembershipVerifier) checkActiveRoot(nowMS uint64) error {
	if v.checkRoot == nil {
		return nil
	}
	return v.checkRoot(nowMS)
}

// Verify verifies a presentation's member, ordered federation path,
// groups and optional logged capability deltas. Every supplied item must have
// fresh status and a content-bound receipt under its authenticated issuer.
func (v *MembershipVerifier) Verify(wire []byte, deltas [][]byte, sources MembershipSources, nowMS uint64) (VerifiedMembership, error) {
	presentation, err := DecodePresentation(wire)
	if err != nil {
		return VerifiedMembership{}, err
	}
	return v.verifyPresentation(presentation, deltas, sources, nowMS)
}

// TrustBundleSource pulls current publications for the expected Sites.
// Supply a DIDResolver for the direct HTTPS path.
type TrustBundleSource interface {
	FetchTrustBundle(context.Context, string) (XSiteTrustBundle, error)
}

// VerifyWithLivePublication requires fresh publication for every federation
// link, in addition to ordinary authority checks. The caller supplies the
// decision clock so the authority is checked again after the network work.
func (v *MembershipVerifier) VerifyWithLivePublication(ctx context.Context, wire []byte, deltas [][]byte,
	sources MembershipSources, publication TrustBundleSource, clock func() (uint64, error)) (VerifiedMembership, error) {
	return v.verifyPublications(ctx, wire, deltas, sources, publication, nil, clock)
}

// VerifyWithCachedPublication requires at least one live pull and permits
// fresh, exact publication observations for other links from the same source.
func (v *MembershipVerifier) VerifyWithCachedPublication(ctx context.Context, wire []byte, deltas [][]byte,
	sources MembershipSources, cache *PublicationCache, clock func() (uint64, error)) (VerifiedMembership, error) {
	if cache == nil {
		return VerifiedMembership{}, ErrPublicationCache
	}
	return v.verifyPublications(ctx, wire, deltas, sources, cache.source, cache, clock)
}

func (v *MembershipVerifier) verifyPublications(ctx context.Context, wire []byte, deltas [][]byte,
	sources MembershipSources, publication TrustBundleSource, cache *PublicationCache,
	clock func() (uint64, error)) (VerifiedMembership, error) {
	if clock == nil {
		return VerifiedMembership{}, ErrMembershipPolicy
	}
	if err := ctx.Err(); err != nil {
		return VerifiedMembership{}, err
	}
	presentation, err := DecodePresentation(wire)
	if err != nil {
		return VerifiedMembership{}, err
	}
	var lastTime uint64
	readTime := func() (uint64, error) {
		now, err := clock()
		if err != nil {
			return 0, err
		}
		if now < lastTime {
			return 0, ErrTime
		}
		lastTime = now
		return now, nil
	}
	started, err := readTime()
	if err != nil {
		return VerifiedMembership{}, err
	}
	member, err := v.verifyPresentation(presentation, deltas, sources, started)
	if err != nil || len(presentation.Chain) == 0 {
		return member, err
	}
	if publication == nil {
		return VerifiedMembership{}, ErrMembershipPolicy
	}
	savedDeltas := make([][]byte, len(deltas))
	for i, delta := range deltas {
		savedDeltas[i] = bytes.Clone(delta)
	}
	live := false
	var issuers []string
	for hop, carrier := range presentation.Chain {
		logged, err := decodeLoggedHybrid44(carrier, maxCarrierCredential)
		if err != nil {
			return VerifiedMembership{}, err
		}
		claim, err := DecodeXSiteClaim(logged.envelope.Payload)
		if err != nil {
			return VerifiedMembership{}, err
		}
		if cache == nil {
			bundle, err := publication.FetchTrustBundle(ctx, claim.Issuer)
			if err != nil {
				return VerifiedMembership{}, fmt.Errorf("link %d publication: %w", hop, err)
			}
			if !matchesPublication(bundle, claim.Issuer, carrier) {
				return VerifiedMembership{}, fmt.Errorf("link %d: %w", hop, ErrChainPublication)
			}
			live = true
			continue
		}

		issuers = append(issuers, claim.Issuer)
		at, err := readTime()
		if err != nil {
			return VerifiedMembership{}, err
		}
		cached := cache.cachedMatch(claim.Issuer, carrier, at)
		if live && cached {
			continue
		}
		matched, err := cache.pull(ctx, claim.Issuer, carrier, at)
		if errors.Is(err, ErrPublicationUnavailable) && cached {
			continue
		}
		if err != nil {
			return VerifiedMembership{}, fmt.Errorf("link %d publication: %w", hop, err)
		}
		if !matched {
			return VerifiedMembership{}, fmt.Errorf("link %d: %w", hop, ErrChainPublication)
		}
		live = true
	}
	if !live {
		return VerifiedMembership{}, ErrNoLivePublication
	}
	if err := ctx.Err(); err != nil {
		return VerifiedMembership{}, err
	}
	finished, err := readTime()
	if err != nil {
		return VerifiedMembership{}, err
	}
	member, err = v.verifyPresentation(presentation, savedDeltas, sources, finished)
	if err != nil || cache == nil {
		return member, err
	}
	final, err := readTime()
	if err != nil {
		return VerifiedMembership{}, err
	}
	if err := member.CheckTime(final); err != nil {
		return VerifiedMembership{}, err
	}
	if hop, missing := cache.firstMissing(issuers, presentation.Chain, final); missing {
		return VerifiedMembership{}, fmt.Errorf("link %d: %w", hop, ErrChainPublication)
	}
	return member, nil
}

func (v *MembershipVerifier) verifyPresentation(presentation Presentation, deltas [][]byte, sources MembershipSources,
	nowMS uint64) (VerifiedMembership, error) {
	if v == nil || len(v.roots) == 0 || sources.receipt == nil || sources.status == nil {
		return VerifiedMembership{}, ErrMembershipPolicy
	}
	if err := v.checkActiveRoot(nowMS); err != nil {
		return VerifiedMembership{}, err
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
	decision := membershipDecision{verifier: v, sources: sources, now: nowMS, deadline: math.MaxUint64}
	authority, err := decision.walk(claim.Issuer, presentation.Chain)
	if err != nil {
		return VerifiedMembership{}, err
	}
	keys := authority.keys
	if err := verifyClaimContext(logged.envelope, "member-vc", v.audienceBinding(), authority.issuer, claim.Issuer,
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
	if err := v.checkActiveRoot(nowMS); err != nil {
		return VerifiedMembership{}, err
	}
	slices.Sort(scopes)
	binding := memberProofBinding{
		memberID: claim.ID, digest: memberCredentialDigest(logged.wire), thumbprint: claim.Thumbprint, key: claim.Keys.Ed25519,
		from: nowMS, until: decision.deadline,
	}
	return VerifiedMembership{Member: *claim, Scopes: scopes, ValidUntilMS: decision.deadline,
		reaffirmation: binding, verifier: v, status: decision.status, statusStoreID: sources.statusStoreID}, nil
}

type membershipStatusReference struct {
	issuer string
	key    [32]byte
	ref    StatusReference
}

type membershipDecision struct {
	verifier      *MembershipVerifier
	sources       MembershipSources
	status        []membershipStatusReference
	now, deadline uint64
	head          transparency.CheckpointFloor
	haveHead      bool
}

func (d *membershipDecision) check(logged loggedEnvelope, purpose, issuer string, keys KeySet,
	ref StatusReference, expires uint64) error {
	receipt, err := d.sources.receipt(logged.reference())
	if err != nil {
		return err
	}
	if err := logged.verifyReceipt(purpose, d.verifier.audienceBinding(), keys, d.verifier.log, receipt, d.now); err != nil {
		return err
	}
	if head := receipt.HeadFloor(); d.haveHead && head != d.head {
		return ErrCredentialReceipt
	} else {
		d.head, d.haveHead = head, true
	}
	status, err := d.sources.status(issuer, ref, d.now)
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
	if age := d.sources.maxStatusAgeMS; age != 0 && age < status.claim.ValidUntilMS-status.claim.IssuedAtMS {
		// A shorter local interval ends before signed expiry, so addition cannot overflow.
		deadline = min(deadline, status.claim.IssuedAtMS+age)
	}
	if d.now >= deadline {
		return ErrTime
	}
	d.deadline = min(d.deadline, deadline)
	d.status = append(d.status, membershipStatusReference{issuer: issuer, key: keys.Ed25519, ref: ref})
	return nil
}

type membershipAuthority struct {
	issuer         string
	keys           KeySet
	sites, ceiling []string
}

func (d *membershipDecision) walk(issuer string, chain [][]byte) (membershipAuthority, error) {
	if keys, direct := d.verifier.roots[issuer]; direct {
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
			keys, trusted := d.verifier.roots[link.Issuer]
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
		if err := verifyClaimContext(logged.envelope, "x-site-trust", d.verifier.audienceBinding(), authority.issuer, link.Issuer,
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
		claim, err := verifyCapabilityDeltaEnvelope(logged.envelope, d.verifier.audienceBinding(), member.Issuer, keys.Ed25519[:], keys.MLDSA[:], member.ID, d.now)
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
		keys, trusted := d.verifier.roots[group.Issuer]
		if !trusted {
			return nil, fmt.Errorf("group %d: %w", i, ErrMembershipGroup)
		}
		if err := verifyClaimContext(logged.envelope, "federation-group", d.verifier.audienceBinding(), group.Issuer, group.Issuer,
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
