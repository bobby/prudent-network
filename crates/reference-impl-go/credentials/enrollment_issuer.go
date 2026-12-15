package credentials

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"math"
	"slices"
	"sync"
	"unicode/utf8"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/roughtime"
	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
)

const (
	enrollmentOfferTTL  = 600_000
	enrollmentTokenTTL  = 300_000
	maxEnrollmentState  = 4096
	maxEnrollmentPIN    = 1024
	enrollmentGrant     = "urn:ietf:params:oauth:grant-type:pre-authorized_code"
	enrollmentConfig    = "MeshMembershipCredential"
	enrollmentProofType = "cose_sign1_admission_vc"
)

var (
	ErrEnrollmentOffer     = errors.New("enrollment offer is absent, expired, or redeemed")
	ErrEnrollmentPIN       = errors.New("enrollment transaction code does not match")
	ErrEnrollmentToken     = errors.New("enrollment token is absent, expired, or redeemed")
	ErrEnrollmentCollision = errors.New("enrollment code or token is already reserved")
	ErrEnrollmentCapacity  = errors.New("enrollment store capacity exceeded")
	errEnrollmentProof     = errors.New("enrollment proof verification failed")
	ErrEnrollmentClock     = errors.New("enrollment issuer time is unavailable or regressed")
	ErrEnrollmentStatus    = errors.New("current enrollment status is unavailable")
	ErrEnrollmentRevoked   = errors.New("the selected enrollment status slot is revoked")
	ErrEnrollmentFrozen    = errors.New("the selected enrollment status bucket is frozen")
)

// EnrollmentApproval is a Site's witnessed approval for one device.
type EnrollmentApproval struct {
	Thumbprint            [32]byte
	Capabilities          []string
	Status                StatusReference
	ValidFrom, ValidUntil uint64
}

type EnrollmentToken struct {
	AccessToken    string `json:"access_token"`
	TokenType      string `json:"token_type"`
	ExpiresIn      uint64 `json:"expires_in"`
	Nonce          string `json:"c_nonce"`
	NonceExpiresIn uint64 `json:"c_nonce_expires_in"`
}

type EnrollmentRequest struct {
	Configuration, ProofType string
	Keys                     KeySet
	Proof                    []byte
}

// EnrollmentIssuance supplies fresh material for one attempted issuance.
// A retry keeps the original credential ID, opening and blinded log request.
type EnrollmentIssuance struct {
	ID                  [16]byte
	Opening, AnchorSeed [32]byte
	Ed25519             ed25519.PrivateKey
	MLDSA               *mldsa.PrivateKey
}

type EnrollmentInclusion struct {
	LogID, Root [32]byte
	Index, Size uint64
	Path        [][32]byte
}

// EnrollmentLog appends a blinded request to the configured log. It must
// authenticate the checkpoint independently of the inclusion response.
type EnrollmentLog func(logID [32]byte, digest [64]byte, anchor transparency.Anchor, nowSeconds uint64) (EnrollmentInclusion, error)

// EnrollmentStatus supplies authenticated status for an exact clock sample.
type EnrollmentStatus func(site string, ref StatusReference, nowMS uint64) (StatusObservation, error)

// IntervalEnrollmentStatus supplies the latest authenticated observation for
// a Site and exact reference. A source that records observations must check
// both bounds before committing. Calls are serialized by the issuer and the
// source must avoid calling back into it.
type IntervalEnrollmentStatus func(site string, ref StatusReference, now roughtime.Interval) (StatusObservation, error)

type enrollmentOffer struct {
	approval EnrollmentApproval
	expires  uint64
	pin      [32]byte
	hasPIN   bool
}

type enrollmentReservation struct {
	offer   enrollmentOffer
	expires uint64
	nonce   string
	mu      sync.Mutex
	pending *pendingEnrollment
}

type pendingEnrollment struct {
	logged loggedEnvelope
	digest [64]byte
}

// EnrollmentAuthority is local policy. Offers and requests never select it.
type EnrollmentAuthority struct {
	Site, IssuerBase string
	Audience         [32]byte
}

// EnrollmentIssuer is the process-local Go conformance issuer. It uses
// caller-supplied entropy and time. Its outstanding offers and tokens
// are discarded on restart. Calls must use a single issuer per Site.
type EnrollmentIssuer struct {
	authority EnrollmentAuthority
	keys      KeySet
	logID     [32]byte
	clock     func() (roughtime.Interval, error)
	submit    EnrollmentLog
	status    IntervalEnrollmentStatus
	capacity  int
	timeFloor roughtime.Interval
	mu        sync.Mutex
	offers    map[[32]byte]enrollmentOffer
	tokens    map[[32]byte]*enrollmentReservation
}

// NewEnrollmentIssuer uses an exact clock for deterministic conformance runs.
func NewEnrollmentIssuer(authority EnrollmentAuthority, keys KeySet, logID [32]byte, capacity int,
	clock func() (uint64, error), status EnrollmentStatus, submit EnrollmentLog) (*EnrollmentIssuer, error) {
	var intervalClock func() (roughtime.Interval, error)
	if clock != nil {
		intervalClock = func() (roughtime.Interval, error) {
			now, err := clock()
			return roughtime.Interval{EarliestMS: now, LatestMS: now}, err
		}
	}
	var intervalStatus IntervalEnrollmentStatus
	if status != nil {
		intervalStatus = func(issuer string, ref StatusReference, now roughtime.Interval) (StatusObservation, error) {
			return status(issuer, ref, now.EarliestMS)
		}
	}
	return NewEnrollmentIssuerWithInterval(authority, keys, logID, capacity, intervalClock, intervalStatus, submit)
}

// NewEnrollmentIssuerWithInterval requires a caller-validated UTC interval.
// Both bounds must be nondecreasing. The source must return an error when it
// cannot establish the bounds, and must avoid calling back into the issuer.
func NewEnrollmentIssuerWithInterval(authority EnrollmentAuthority, keys KeySet, logID [32]byte, capacity int,
	clock func() (roughtime.Interval, error), status IntervalEnrollmentStatus, submit EnrollmentLog) (*EnrollmentIssuer, error) {
	if capacity < 1 || capacity > maxEnrollmentState {
		return nil, ErrEnrollmentCapacity
	}
	if !validDID(authority.Site) || clock == nil || status == nil || submit == nil {
		return nil, ErrClaim
	}
	if _, err := deploymentEnrollmentProofBinding(authority.IssuerBase, authority.Audience, [32]byte{}); err != nil {
		return nil, err
	}
	return &EnrollmentIssuer{authority: authority, keys: keys, logID: logID, capacity: capacity, clock: clock, submit: submit, status: status,
		offers: make(map[[32]byte]enrollmentOffer), tokens: make(map[[32]byte]*enrollmentReservation)}, nil
}

func (s *EnrollmentIssuer) nowLocked() (roughtime.Interval, error) {
	now, err := s.clock()
	if err != nil {
		return roughtime.Interval{}, errors.Join(ErrEnrollmentClock, err)
	}
	if now.EarliestMS > now.LatestMS || now.EarliestMS < s.timeFloor.EarliestMS || now.LatestMS < s.timeFloor.LatestMS {
		return roughtime.Interval{}, ErrEnrollmentClock
	}
	s.timeFloor = now
	return now, nil
}

// statusLocked returns the sampled decision interval and signed expiry.
func (s *EnrollmentIssuer) statusLocked(ref StatusReference, now roughtime.Interval, allocating bool) (roughtime.Interval, uint64, error) {
	observation, err := s.status(s.authority.Site, ref, now)
	if err != nil {
		return roughtime.Interval{}, 0, errors.Join(ErrEnrollmentStatus, err)
	}
	now, err = s.nowLocked()
	if err != nil {
		return roughtime.Interval{}, 0, err
	}
	if observation.key != s.keys.Ed25519 {
		return roughtime.Interval{}, 0, ErrEnrollmentStatus
	}
	if now.LatestMS >= observation.claim.ValidUntilMS {
		return roughtime.Interval{}, 0, errors.Join(ErrEnrollmentStatus, ErrTime)
	}
	revoked, err := observation.Revoked(s.authority.Site, ref, now.EarliestMS)
	if err != nil {
		return roughtime.Interval{}, 0, errors.Join(ErrEnrollmentStatus, err)
	}
	if allocating && observation.claim.Frozen {
		return roughtime.Interval{}, 0, ErrEnrollmentFrozen
	}
	if revoked {
		return roughtime.Interval{}, 0, ErrEnrollmentRevoked
	}
	return now, observation.claim.ValidUntilMS, nil
}

func enrollmentExpiry(now roughtime.Interval, ttl, approvedUntil uint64) (uint64, error) {
	if now.EarliestMS > math.MaxUint64-ttl {
		return 0, ErrTime
	}
	expiry := min(now.EarliestMS+ttl, approvedUntil)
	if now.LatestMS >= expiry {
		return 0, ErrTime
	}
	return expiry, nil
}

// Offer records an approval and returns the base64url pre-authorized code.
func (s *EnrollmentIssuer) Offer(code [32]byte, approval EnrollmentApproval, pin *string) (string, error) {
	if approval.ValidFrom >= approval.ValidUntil || !validScopes(approval.Capabilities) ||
		!validText(approval.Status.URL, maxURLBytes) ||
		(pin != nil && (len(*pin) > maxEnrollmentPIN || !utf8.ValidString(*pin))) {
		return "", ErrClaim
	}
	approval.Capabilities = slices.Clone(approval.Capabilities)
	wire := base64.RawURLEncoding.EncodeToString(code[:])
	key := sha256.Sum256([]byte(wire))
	offer := enrollmentOffer{approval: approval, hasPIN: pin != nil}
	if pin != nil {
		offer.pin = sha256.Sum256([]byte(*pin))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now, err := s.nowLocked()
	if err != nil {
		return "", err
	}
	for key, entry := range s.offers {
		if now.EarliestMS >= entry.expires {
			delete(s.offers, key)
		}
	}
	if _, exists := s.offers[key]; exists {
		return "", ErrEnrollmentCollision
	}
	if len(s.offers) == s.capacity {
		return "", ErrEnrollmentCapacity
	}
	now, _, err = s.statusLocked(approval.Status, now, true)
	if err != nil {
		return "", err
	}
	offer.expires, err = enrollmentExpiry(now, enrollmentOfferTTL, approval.ValidUntil)
	if err != nil {
		return "", err
	}
	s.offers[key] = offer
	return wire, nil
}

// Exchange validates the offer and optional PIN, reserves the token, and
// consumes the offer in one local transaction.
func (s *EnrollmentIssuer) Exchange(grant, code string, pin *string, token, nonce [32]byte) (EnrollmentToken, error) {
	if grant != enrollmentGrant || len(code) > maxEnrollmentNonce || (pin != nil && len(*pin) > maxEnrollmentPIN) {
		return EnrollmentToken{}, ErrClaim
	}
	codeKey := sha256.Sum256([]byte(code))
	wire := base64.RawURLEncoding.EncodeToString(token[:])
	tokenKey := sha256.Sum256([]byte(wire))
	s.mu.Lock()
	defer s.mu.Unlock()
	now, err := s.nowLocked()
	if err != nil {
		return EnrollmentToken{}, err
	}
	offer, ok := s.offers[codeKey]
	if !ok || now.LatestMS >= offer.expires {
		return EnrollmentToken{}, ErrEnrollmentOffer
	}
	if offer.hasPIN != (pin != nil) {
		return EnrollmentToken{}, ErrEnrollmentPIN
	}
	if pin != nil {
		got := sha256.Sum256([]byte(*pin))
		if subtle.ConstantTimeCompare(offer.pin[:], got[:]) != 1 {
			return EnrollmentToken{}, ErrEnrollmentPIN
		}
	}
	for key, entry := range s.tokens {
		if now.EarliestMS >= entry.expires {
			delete(s.tokens, key)
		}
	}
	if _, exists := s.tokens[tokenKey]; exists {
		return EnrollmentToken{}, ErrEnrollmentCollision
	}
	if len(s.tokens) == s.capacity {
		return EnrollmentToken{}, ErrEnrollmentCapacity
	}
	now, _, err = s.statusLocked(offer.approval.Status, now, false)
	if err != nil {
		return EnrollmentToken{}, err
	}
	if now.LatestMS >= offer.expires {
		return EnrollmentToken{}, ErrEnrollmentOffer
	}
	expiry, err := enrollmentExpiry(now, enrollmentTokenTTL, offer.approval.ValidUntil)
	if err != nil {
		return EnrollmentToken{}, err
	}
	challenge := base64.RawURLEncoding.EncodeToString(nonce[:])
	s.tokens[tokenKey] = &enrollmentReservation{offer: offer, expires: expiry, nonce: challenge}
	delete(s.offers, codeKey)
	remaining := (expiry - now.LatestMS) / 1000
	return EnrollmentToken{AccessToken: wire, TokenType: "Bearer", ExpiresIn: remaining,
		Nonce: challenge, NonceExpiresIn: remaining}, nil
}

func (s *EnrollmentIssuer) authorizeEnrollmentLocked(key [32]byte, reservation *enrollmentReservation,
	ceiling uint64) (uint64, error) {
	now, err := s.checkEnrollmentLocked(key, reservation)
	if err != nil {
		return 0, err
	}
	if now.LatestMS >= ceiling {
		return 0, ErrEnrollmentStatus
	}
	now, deadline, err := s.statusLocked(reservation.offer.approval.Status, now, false)
	if err != nil {
		return 0, err
	}
	if now.LatestMS >= reservation.expires {
		return 0, ErrEnrollmentToken
	}
	if now.LatestMS >= ceiling {
		return 0, ErrEnrollmentStatus
	}
	return min(ceiling, deadline), nil
}

func (s *EnrollmentIssuer) checkEnrollmentLocked(key [32]byte, expected *enrollmentReservation) (roughtime.Interval, error) {
	now, err := s.nowLocked()
	if err != nil {
		return roughtime.Interval{}, err
	}
	if expected == nil || s.tokens[key] != expected || now.LatestMS >= expected.expires {
		return roughtime.Interval{}, ErrEnrollmentToken
	}
	if now.EarliestMS < expected.offer.approval.ValidFrom {
		return roughtime.Interval{}, errors.Join(ErrEnrollmentToken, ErrTime)
	}
	return now, nil
}

// Redeem authenticates the witnessed four-key device and the proof before
// signing and logging the Member VC. It returns the detached logged bytes.
func (s *EnrollmentIssuer) Redeem(token string, req EnrollmentRequest, material EnrollmentIssuance) ([]byte, error) {
	if len(token) > maxEnrollmentNonce || req.Configuration != enrollmentConfig ||
		req.ProofType != enrollmentProofType {
		return nil, ErrClaim
	}
	key := sha256.Sum256([]byte(token))
	s.mu.Lock()
	reservation := s.tokens[key]
	_, err := s.checkEnrollmentLocked(key, reservation)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if req.Keys.Thumbprint() != reservation.offer.approval.Thumbprint {
		return nil, ErrThumbprint
	}
	if err := VerifyDeploymentEnrollmentProof(req.Proof, reservation.nonce, s.authority.Site, s.authority.IssuerBase, s.authority.Audience, reservation.offer.approval.Thumbprint, req.Keys.Ed25519[:]); err != nil {
		return nil, errors.Join(errEnrollmentProof, err)
	}
	reservation.mu.Lock()
	defer reservation.mu.Unlock()
	s.mu.Lock()
	statusDeadline, err := s.authorizeEnrollmentLocked(key, reservation, math.MaxUint64)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if reservation.pending == nil {
		reservation.pending, err = s.prepareEnrollment(reservation.offer.approval, req.Keys, material)
		if err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	now, err := s.checkEnrollmentLocked(key, reservation)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if now.LatestMS >= statusDeadline {
		return nil, ErrEnrollmentStatus
	}
	wire, err := reservation.pending.submit(s.submit, now.EarliestMS/1000)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.authorizeEnrollmentLocked(key, reservation, statusDeadline); err != nil {
		return nil, err
	}
	delete(s.tokens, key)
	return wire, nil
}

func (s *EnrollmentIssuer) prepareEnrollment(approval EnrollmentApproval, keys KeySet,
	material EnrollmentIssuance) (*pendingEnrollment, error) {
	if len(material.Ed25519) != ed25519.PrivateKeySize || material.MLDSA == nil ||
		!bytes.Equal(material.Ed25519.Public().(ed25519.PublicKey), s.keys.Ed25519[:]) ||
		!bytes.Equal(material.MLDSA.PublicKey().Bytes(), s.keys.MLDSA[:]) {
		return nil, ErrIssuer
	}
	claim := MemberClaim{ID: material.ID, Issuer: s.authority.Site, Thumbprint: approval.Thumbprint, Keys: keys,
		Capabilities: approval.Capabilities, Status: approval.Status,
		ValidFrom: approval.ValidFrom, ValidUntil: approval.ValidUntil}
	payload, err := claim.Encode()
	if err != nil {
		return nil, err
	}
	envelope, err := cose.Sign(cose.Hybrid44, payload, "member-vc", s.authority.Audience[:], material.Ed25519, material.MLDSA)
	if err != nil {
		return nil, err
	}
	if err := envelope.Verify("member-vc", s.authority.Audience[:], s.keys.Ed25519[:], s.keys.MLDSA[:]); err != nil {
		return nil, err
	}
	wire, err := envelope.Encode()
	if err != nil {
		return nil, err
	}
	context, err := cose.ExternalAAD("member-vc", s.authority.Audience[:])
	if err != nil {
		return nil, err
	}
	digest, err := transparency.Digest(context, s.keys.Thumbprint(), s.logID, material.Opening, wire)
	if err != nil {
		return nil, err
	}
	anchor, err := transparency.Sign(digest, material.AnchorSeed)
	if err != nil {
		return nil, err
	}
	if anchor.Public == s.keys.Ed25519 {
		return nil, ErrCredentialReceipt
	}
	return &pendingEnrollment{logged: loggedEnvelope{wire: wire, opening: material.Opening, log: s.logID, anchor: anchor},
		digest: digest}, nil
}

func (p *pendingEnrollment) submit(appendLog EnrollmentLog, nowSeconds uint64) ([]byte, error) {
	logged := p.logged
	proof, err := appendLog(logged.log, p.digest, logged.anchor, nowSeconds)
	if err != nil {
		return nil, err
	}
	if proof.LogID != logged.log || len(proof.Path) > maxProofHashes {
		return nil, ErrCredentialReceipt
	}
	entry, err := logged.anchor.Entry(p.digest)
	if err != nil {
		return nil, err
	}
	root, ok := inclusionRoot(transparency.Leaf(entry), proof.Index, proof.Size, proof.Path)
	if !ok || root != proof.Root {
		return nil, ErrCredentialReceipt
	}
	logged.index, logged.size, logged.root, logged.path = proof.Index, proof.Size, proof.Root, proof.Path
	return logged.encode(), nil
}
