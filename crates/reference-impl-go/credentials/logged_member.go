package credentials

import (
	"errors"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
)

var ErrLoggedReceipt = errors.New("credential receipt does not match the authenticated checkpoint")

// VerifyLoggedMember authenticates the exact signed member credential against
// the pinned issuer and log. The caller supplies a current or retained
// checkpoint receipt from the independently configured log. Admission callers
// still need status, possession and any applicable delegation policy.
func VerifyLoggedMember(wire []byte, issuer string, issuerKeys KeySet, logID [32]byte,
	checkpoint transparency.CheckpointReceipt, nowMS uint64) (*MemberClaim, error) {
	if !checkpoint.ValidAt(nowMS) || checkpoint.HeadFloor().LogID != logID {
		return nil, ErrLoggedReceipt
	}
	return verifyLoggedMember(wire, issuer, issuerKeys, logID, checkpoint.Reference(), nowMS)
}

func verifyLoggedMember(wire []byte, issuer string, issuerKeys KeySet, logID [32]byte,
	reference transparency.CheckpointReference, nowMS uint64) (*MemberClaim, error) {
	logged, err := decodeLoggedHybrid44(wire, maxCarrierCredential)
	if err != nil {
		return nil, err
	}
	claim, err := verifyMemberEnvelope(logged.envelope, issuer, issuerKeys.Ed25519[:], issuerKeys.MLDSA[:], nowMS)
	if err != nil {
		return nil, err
	}
	if err := logged.verifyReceipt("member-vc", nil, issuerKeys, logID, reference); err != nil {
		return nil, err
	}
	return claim, nil
}

func (logged loggedHybrid44) verifyReceipt(purpose string, binding []byte, issuer KeySet, logID [32]byte,
	reference transparency.CheckpointReference) error {
	if logged.log != logID || logged.size != reference.TreeSize || logged.root != reference.RootHash {
		return ErrLoggedReceipt
	}
	context, err := cose.ExternalAAD(purpose, binding)
	if err != nil {
		return err
	}
	digest, err := transparency.Digest(context, issuer.Thumbprint(), logID, logged.opening, logged.wire)
	if err != nil {
		return err
	}
	if err := logged.anchor.Verify(digest); err != nil {
		return ErrLoggedReceipt
	}
	entry, err := logged.anchor.Entry(digest)
	if err != nil {
		return err
	}
	root, ok := inclusionRoot(transparency.Leaf(entry), logged.index, logged.size, logged.path)
	if !ok || root != reference.RootHash {
		return ErrLoggedReceipt
	}
	return nil
}
