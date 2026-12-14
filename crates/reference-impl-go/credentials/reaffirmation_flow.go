package credentials

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
)

const (
	maxReaffirmationMessage           = 4096
	reaffirmationTimestampToleranceMS = 60_000
	reaffirmationChallengeLifetimeMS  = 300_000
)

var (
	ErrReaffirmationSite  = errors.New("reaffirmation names a different Site")
	ErrReaffirmationProof = errors.New("invalid reaffirmation member signature or challenge ID")
)

type ReaffirmationRequest struct {
	MemberID           [16]byte
	Digest, Thumbprint [32]byte
	MemberTimestamp    uint64
	TargetSite         string
}

func DecodeReaffirmationRequest(wire []byte) (ReaffirmationRequest, error) {
	r := openReaffirmationMessage(wire, 7, "reaffirm_request")
	var request ReaffirmationRequest
	r.key("vc_id")
	r.fixedBytes(request.MemberID[:], "vc_id")
	r.key("target_site_did")
	request.TargetSite = r.text(maxDIDBytes, "target_site_did")
	r.key("member_timestamp")
	request.MemberTimestamp = r.head(0, math.MaxUint64, "member_timestamp")
	r.key("credential_digest")
	r.fixedBytes(request.Digest[:], "credential_digest")
	r.key("subject_pubkey_thumbprint")
	r.fixedBytes(request.Thumbprint[:], "subject_pubkey_thumbprint")
	if !validDID(request.TargetSite) {
		r.fail("target_site_did")
	}
	if err := r.finish(); err != nil {
		return ReaffirmationRequest{}, err
	}
	return request, nil
}

func (r ReaffirmationRequest) Encode() ([]byte, error) {
	if !validDID(r.TargetSite) {
		return nil, ErrClaim
	}
	wire := reaffirmationHeader(7, "reaffirm_request")
	wire = appendBytes(appendText(wire, "vc_id"), r.MemberID[:])
	wire = appendText(appendText(wire, "target_site_did"), r.TargetSite)
	wire = appendHead(appendText(wire, "member_timestamp"), 0, r.MemberTimestamp)
	wire = appendBytes(appendText(wire, "credential_digest"), r.Digest[:])
	return appendBytes(appendText(wire, "subject_pubkey_thumbprint"), r.Thumbprint[:]), nil
}

// BuildReaffirmationRequest binds the request to the exact inner member
// envelope held by the requesting client.
func BuildReaffirmationRequest(memberWire []byte, targetSite string, nowMS uint64) ([]byte, error) {
	member, err := decodeReaffirmingMember(memberWire)
	if err != nil {
		return nil, err
	}
	if nowMS < member.ValidFrom || nowMS >= member.ValidUntil {
		return nil, ErrTime
	}
	request := ReaffirmationRequest{MemberID: member.ID, Digest: memberCredentialDigest(memberWire),
		Thumbprint: member.Thumbprint, MemberTimestamp: nowMS, TargetSite: targetSite}
	return request.Encode()
}

type ReaffirmationChallenge struct {
	ID, Nonce, MemberID                            [16]byte
	Digest                                         [32]byte
	Site                                           string
	SiteTimestamp, ValidUntil, AuthorityValidUntil uint64
}

func DecodeReaffirmationChallenge(wire []byte) (ReaffirmationChallenge, error) {
	r := openReaffirmationMessage(wire, 10, "reaffirm_challenge")
	var c ReaffirmationChallenge
	r.key("nonce")
	r.fixedBytes(c.Nonce[:], "nonce")
	r.key("vc_id")
	r.fixedBytes(c.MemberID[:], "vc_id")
	r.key("site_did")
	c.Site = r.text(maxDIDBytes, "site_did")
	r.key("valid_until")
	c.ValidUntil = r.head(0, math.MaxUint64, "valid_until")
	r.key("challenge_id")
	r.fixedBytes(c.ID[:], "challenge_id")
	r.key("site_timestamp")
	c.SiteTimestamp = r.head(0, math.MaxUint64, "site_timestamp")
	r.key("credential_digest")
	r.fixedBytes(c.Digest[:], "credential_digest")
	r.key("authority_valid_until")
	c.AuthorityValidUntil = r.head(0, math.MaxUint64, "authority_valid_until")
	if err := r.finish(); err != nil {
		return ReaffirmationChallenge{}, err
	}
	if err := c.validate(); err != nil {
		return ReaffirmationChallenge{}, err
	}
	return c, nil
}

func (c ReaffirmationChallenge) validate() error {
	if !validDID(c.Site) {
		return ErrClaim
	}
	if c.SiteTimestamp > math.MaxUint64-reaffirmationChallengeLifetimeMS ||
		c.ValidUntil <= c.SiteTimestamp || c.ValidUntil > c.SiteTimestamp+reaffirmationChallengeLifetimeMS ||
		c.ValidUntil > c.AuthorityValidUntil {
		return ErrTime
	}
	return nil
}

func (c ReaffirmationChallenge) Encode() ([]byte, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	wire := reaffirmationHeader(10, "reaffirm_challenge")
	wire = appendBytes(appendText(wire, "nonce"), c.Nonce[:])
	wire = appendBytes(appendText(wire, "vc_id"), c.MemberID[:])
	wire = appendText(appendText(wire, "site_did"), c.Site)
	wire = appendHead(appendText(wire, "valid_until"), 0, c.ValidUntil)
	wire = appendBytes(appendText(wire, "challenge_id"), c.ID[:])
	wire = appendHead(appendText(wire, "site_timestamp"), 0, c.SiteTimestamp)
	wire = appendBytes(appendText(wire, "credential_digest"), c.Digest[:])
	return appendHead(appendText(wire, "authority_valid_until"), 0, c.AuthorityValidUntil), nil
}

type ReaffirmationProof struct {
	ChallengeID [16]byte
	Signature   [64]byte
}

func DecodeReaffirmationProof(wire []byte) (ReaffirmationProof, error) {
	r := openReaffirmationMessage(wire, 4, "reaffirm_proof")
	var proof ReaffirmationProof
	r.key("member_sig")
	r.fixedBytes(proof.Signature[:], "member_sig")
	r.key("challenge_id")
	r.fixedBytes(proof.ChallengeID[:], "challenge_id")
	if err := r.finish(); err != nil {
		return ReaffirmationProof{}, err
	}
	return proof, nil
}

func (p ReaffirmationProof) Encode() []byte {
	wire := reaffirmationHeader(4, "reaffirm_proof")
	wire = appendBytes(appendText(wire, "member_sig"), p.Signature[:])
	return appendBytes(appendText(wire, "challenge_id"), p.ChallengeID[:])
}

func reaffirmationHeader(fields uint64, kind string) []byte {
	wire := appendHead(appendText(appendHead(nil, 5, fields), "v"), 0, 1)
	return appendText(appendText(wire, "type"), kind)
}

func openReaffirmationMessage(wire []byte, fields uint64, kind string) claimReader {
	r := claimReader{wire: wire}
	if len(wire) > maxReaffirmationMessage {
		r.fail("reaffirmation message size")
		return r
	}
	r.exact(5, fields, kind)
	r.key("v")
	r.exact(0, 1, "version")
	r.key("type")
	r.key(kind)
	return r
}

func decodeReaffirmingMember(wire []byte) (*MemberClaim, error) {
	envelope, err := cose.Decode(wire, cose.Hybrid44, maxClaimBytes)
	if err != nil {
		return nil, err
	}
	return DecodeMemberClaim(envelope.Payload)
}

func authenticateReaffirmationChallenge(wire []byte, expectedSite string, siteKey [32]byte) (ReaffirmationChallenge, error) {
	return authenticateReaffirmationChallengeForAudience(wire, expectedSite, siteKey, nil)
}

func reaffirmationAudienceBinding(audience *[32]byte) []byte {
	if audience == nil {
		return nil
	}
	return audience[:]
}

func authenticateReaffirmationChallengeForAudience(wire []byte, expectedSite string, siteKey [32]byte,
	audience *[32]byte) (ReaffirmationChallenge, error) {
	envelope, err := cose.Decode(wire, cose.Sign1, maxReaffirmationMessage)
	if err != nil {
		return ReaffirmationChallenge{}, err
	}
	if err := envelope.Verify("reaffirmation-challenge", reaffirmationAudienceBinding(audience), siteKey[:], nil); err != nil {
		return ReaffirmationChallenge{}, err
	}
	challenge, err := DecodeReaffirmationChallenge(envelope.Payload)
	if err != nil {
		return ReaffirmationChallenge{}, err
	}
	if challenge.Site != expectedSite {
		return ReaffirmationChallenge{}, ErrReaffirmationSite
	}
	return challenge, nil
}

// ReaffirmationProofSigningInput is the ADR-0144 Ed25519 signing input.
// Authenticate the challenge before passing it to a signer.
func ReaffirmationProofSigningInput(challenge ReaffirmationChallenge, siteKey [32]byte) ([]byte, error) {
	return reaffirmationProofSigningInput(challenge, siteKey, nil)
}

func reaffirmationProofSigningInput(challenge ReaffirmationChallenge, siteKey [32]byte, audience *[32]byte) ([]byte, error) {
	if err := challenge.validate(); err != nil {
		return nil, err
	}
	wire := []byte("prudent-rac-proof-v2\x00")
	if audience != nil {
		wire = []byte("prudent-rac-proof-v3\x00")
	}
	for _, data := range [][]byte{
		challenge.ID[:], challenge.Nonce[:], binary.BigEndian.AppendUint64(nil, challenge.SiteTimestamp),
		binary.BigEndian.AppendUint64(nil, challenge.ValidUntil), binary.BigEndian.AppendUint64(nil, challenge.AuthorityValidUntil),
		challenge.MemberID[:], challenge.Digest[:], []byte(challenge.Site), siteKey[:],
	} {
		wire = binary.BigEndian.AppendUint32(wire, uint32(len(data)))
		wire = append(wire, data...)
	}
	if audience != nil {
		wire = binary.BigEndian.AppendUint32(wire, uint32(len(audience)))
		wire = append(wire, audience[:]...)
	}
	return wire, nil
}

// SignReaffirmationProof verifies the Site signature, expected Site, exact
// member envelope and validity bounds before using the member signing key.
func SignReaffirmationProof(challengeWire, memberWire []byte, expectedSite string, siteKey [32]byte,
	memberKey ed25519.PrivateKey, nowMS uint64) ([]byte, error) {
	return signReaffirmationProof(challengeWire, memberWire, expectedSite, siteKey, memberKey, nowMS, nil)
}

// SignReaffirmationProofForAudience requires the independently provisioned
// deployment before authenticating the challenge and using the member key.
func SignReaffirmationProofForAudience(challengeWire, memberWire []byte, expectedSite string, siteKey [32]byte,
	memberKey ed25519.PrivateKey, nowMS uint64, audience [32]byte) ([]byte, error) {
	if audience == ([32]byte{}) {
		return nil, ErrMembershipPolicy
	}
	return signReaffirmationProof(challengeWire, memberWire, expectedSite, siteKey, memberKey, nowMS, &audience)
}

func signReaffirmationProof(challengeWire, memberWire []byte, expectedSite string, siteKey [32]byte,
	memberKey ed25519.PrivateKey, nowMS uint64, audience *[32]byte) ([]byte, error) {
	challenge, err := authenticateReaffirmationChallengeForAudience(challengeWire, expectedSite, siteKey, audience)
	if err != nil {
		return nil, err
	}
	member, err := decodeReaffirmingMember(memberWire)
	if err != nil {
		return nil, err
	}
	digest := memberCredentialDigest(memberWire)
	if challenge.MemberID != member.ID || subtle.ConstantTimeCompare(challenge.Digest[:], digest[:]) != 1 {
		return nil, ErrCredentialReference
	}
	if len(memberKey) != ed25519.PrivateKeySize ||
		subtle.ConstantTimeCompare(memberKey[ed25519.SeedSize:], member.Keys.Ed25519[:]) != 1 {
		return nil, ErrReaffirmationProof
	}
	if (nowMS < challenge.SiteTimestamp && challenge.SiteTimestamp-nowMS > reaffirmationTimestampToleranceMS) ||
		nowMS >= challenge.ValidUntil || nowMS < member.ValidFrom || nowMS >= member.ValidUntil ||
		challenge.AuthorityValidUntil > member.ValidUntil {
		return nil, ErrTime
	}
	input, err := reaffirmationProofSigningInput(challenge, siteKey, audience)
	if err != nil {
		return nil, err
	}
	proof := ReaffirmationProof{ChallengeID: challenge.ID, Signature: [64]byte(ed25519.Sign(memberKey, input))}
	return proof.Encode(), nil
}

type memberProofBinding struct {
	memberID                [16]byte
	digest, thumbprint, key [32]byte
	from, until             uint64
}

// VerifyReaffirmationProof authenticates a response against the signed
// challenge and an authenticated membership decision for the current request.
// The issuer must still consume the exact retained challenge atomically
// before releasing a RAC.
func VerifyReaffirmationProof(proofWire, challengeWire []byte, expectedSite string, siteKey [32]byte,
	member VerifiedMembership, nowMS uint64) error {
	if member.verifier == nil {
		return ErrMembershipPolicy
	}
	audience := member.verifier.audience
	challenge, err := authenticateReaffirmationChallengeForAudience(challengeWire, expectedSite, siteKey, audience)
	if err != nil {
		return err
	}
	proof, err := DecodeReaffirmationProof(proofWire)
	if err != nil {
		return err
	}
	return verifyReaffirmationProof(proof, challenge, siteKey, member.reaffirmation, nowMS, audience)
}

func verifyReaffirmationProof(proof ReaffirmationProof, challenge ReaffirmationChallenge, siteKey [32]byte,
	member memberProofBinding, nowMS uint64, audience *[32]byte) error {
	if nowMS < member.from || nowMS >= member.until || nowMS < challenge.SiteTimestamp || nowMS >= challenge.ValidUntil {
		return ErrTime
	}
	if member.memberID != challenge.MemberID || subtle.ConstantTimeCompare(member.digest[:], challenge.Digest[:]) != 1 {
		return ErrCredentialReference
	}
	if subtle.ConstantTimeCompare(proof.ChallengeID[:], challenge.ID[:]) != 1 {
		return ErrReaffirmationProof
	}
	input, err := reaffirmationProofSigningInput(challenge, siteKey, audience)
	if err != nil {
		return err
	}
	if !ed25519.Verify(member.key[:], input, proof.Signature[:]) {
		return ErrReaffirmationProof
	}
	return nil
}
