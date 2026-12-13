package credentials

import (
	"crypto/sha256"
	"errors"
	"math/bits"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
)

var ErrCredentialReceipt = errors.New("credential receipt does not authenticate the signed envelope")

// CredentialLogPin selects the independently configured log identity and
// origin for this verifier.
type CredentialLogPin struct {
	ID     [32]byte
	Origin string
}

// LoggedReceiptReference extracts a lookup key from the bounded carrier.
// The caller resolves it against independently retained checkpoint state.
// The reference itself carries no authority.
func LoggedReceiptReference(wire []byte) (transparency.CheckpointReference, error) {
	logged, err := decodeLoggedHybrid44(wire, maxCarrierCredential)
	if err != nil {
		return transparency.CheckpointReference{}, err
	}
	return logged.reference(), nil
}

func (l loggedEnvelope) encode() []byte {
	wire := appendBytes([]byte{0xa4, 0, 1, 1}, l.wire)
	wire = appendBytes(append(wire, 2), l.opening[:])
	wire = appendBytes(append(wire, 3, 0xa3, 0, 1, 1, 0xa3, 0, 1, 1), l.anchor.Public[:])
	wire = appendBytes(append(wire, 2), l.anchor.Signature[:])
	wire = appendBytes(append(wire, 2, 0xa5, 0, 1, 1), l.log[:])
	wire = appendHead(append(wire, 2), 0, l.index)
	wire = appendHead(append(wire, 3), 4, uint64(len(l.path)))
	for _, sibling := range l.path {
		wire = appendBytes(wire, sibling[:])
	}
	wire = appendHead(append(wire, 4, 0xa3, 0, 1, 1), 0, l.size)
	return appendBytes(append(wire, 2), l.root[:])
}

func (l loggedEnvelope) reference() transparency.CheckpointReference {
	return transparency.CheckpointReference{TreeSize: l.size, RootHash: l.root}
}

// VerifyLoggedMember authenticates a Member VC issued by the caller's pinned
// issuer, and its inclusion in an authenticated log. Admission still requires
// member proof of possession, status, and any applicable federation policy.
func VerifyLoggedMember(wire []byte, issuer string, keys KeySet, log CredentialLogPin,
	receipt transparency.CheckpointReceipt, nowMS uint64) (*MemberClaim, error) {
	logged, err := decodeLoggedHybrid44(wire, maxCarrierCredential)
	if err != nil {
		return nil, err
	}
	claim, err := verifyMemberEnvelope(logged.envelope, issuer, keys.Ed25519[:], keys.MLDSA[:], nowMS)
	if err != nil {
		return nil, err
	}
	if err := logged.verifyReceipt("member-vc", nil, keys, log, receipt, nowMS); err != nil {
		return nil, err
	}
	return claim, nil
}

// VerifyLoggedXSite authenticates a single link's signer, claim and receipt.
// The caller must also enforce chain continuation, scope, status and transitivity.
func VerifyLoggedXSite(wire []byte, issuer string, keys KeySet, log CredentialLogPin,
	receipt transparency.CheckpointReceipt, nowMS uint64) (*XSiteClaim, error) {
	logged, err := decodeLoggedHybrid44(wire, maxCarrierCredential)
	if err != nil {
		return nil, err
	}
	claim, err := verifyXSiteEnvelope(logged.envelope, issuer, keys.Ed25519[:], keys.MLDSA[:], nowMS)
	if err != nil {
		return nil, err
	}
	if err := logged.verifyReceipt("x-site-trust", nil, keys, log, receipt, nowMS); err != nil {
		return nil, err
	}
	return claim, nil
}

// VerifyLoggedFederationGroup authenticates the expected administrator's
// group and its receipt. Group applicability and status remain separate checks.
func VerifyLoggedFederationGroup(wire []byte, issuer string, keys KeySet, log CredentialLogPin,
	receipt transparency.CheckpointReceipt, nowMS uint64) (*FederationGroupClaim, error) {
	logged, err := decodeLoggedHybrid44(wire, maxCarrierCredential)
	if err != nil {
		return nil, err
	}
	claim, err := verifyFederationGroupEnvelope(logged.envelope, issuer, keys.Ed25519[:], keys.MLDSA[:], nowMS)
	if err != nil {
		return nil, err
	}
	if err := logged.verifyReceipt("federation-group", nil, keys, log, receipt, nowMS); err != nil {
		return nil, err
	}
	return claim, nil
}

func (l loggedEnvelope) verifyReceipt(purpose string, binding []byte, issuer KeySet, log CredentialLogPin,
	receipt transparency.CheckpointReceipt, nowMS uint64) error {
	if !receipt.ValidAt(nowMS) {
		return ErrTime
	}
	floor := receipt.HeadFloor()
	if log.Origin != floor.Origin || log.ID != floor.LogID {
		return ErrCredentialReceipt
	}
	return l.verifyInclusion(purpose, binding, issuer, log.ID, receipt.Reference())
}

func (l loggedEnvelope) verifyInclusion(purpose string, binding []byte, issuer KeySet,
	logID [32]byte, reference transparency.CheckpointReference) error {
	if l.log != logID || l.reference() != reference {
		return ErrCredentialReceipt
	}
	context, err := cose.ExternalAAD(purpose, binding)
	if err != nil {
		return err
	}
	digest, err := transparency.Digest(context, issuer.Thumbprint(), logID, l.opening, l.wire)
	if err != nil {
		return err
	}
	if err := l.anchor.Verify(digest); err != nil {
		return ErrCredentialReceipt
	}
	entry, err := l.anchor.Entry(digest)
	if err != nil {
		return err
	}
	root, ok := inclusionRoot(transparency.Leaf(entry), l.index, l.size, l.path)
	if !ok || root != reference.RootHash {
		return ErrCredentialReceipt
	}
	return nil
}

// Paths run leaf to root and are capped by the fixed receipt decoder.
func inclusionRoot(leaf [32]byte, index, size uint64, path [][32]byte) ([32]byte, bool) {
	if index >= size {
		return [32]byte{}, false
	}
	if size == 1 {
		return leaf, len(path) == 0
	}
	if len(path) == 0 {
		return [32]byte{}, false
	}
	var left, right [32]byte
	last := len(path) - 1
	split := uint64(1) << (bits.Len64(size-1) - 1)
	var ok bool
	if index < split {
		left, ok = inclusionRoot(leaf, index, split, path[:last])
		right = path[last]
	} else {
		left = path[last]
		right, ok = inclusionRoot(leaf, index-split, size-split, path[:last])
	}
	buffer := [65]byte{1}
	copy(buffer[1:33], left[:])
	copy(buffer[33:], right[:])
	return sha256.Sum256(buffer[:]), ok
}
