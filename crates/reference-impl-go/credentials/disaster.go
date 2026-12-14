package credentials

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"

	"filippo.io/edwards25519"
	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/roughtime"
)

const (
	maxDisasterAuthorization = 16 * 1024
	maxDisasterRoster        = 8 * 1024
	maxDisasterEntry         = 24 * 1024
	maxDisasterProof         = 4 * 1024
	maxDisasterOfficers      = 64
	maxDisasterOfficerID     = 64
	maxDisasterValidity      = 30 * 24 * 60 * 60 * 1000
	disasterOfficerTag       = "prudent-disaster-officer-v1\x00"
	disasterRootTag          = "prudent-disaster-site-root-v1\x00"
	disasterScopedOfficerTag = "prudent-disaster-officer-v2\x00"
	disasterScopedRootTag    = "prudent-disaster-site-root-v2\x00"
)

var (
	ErrDisasterRound  = errors.New("invalid disaster round opening")
	ErrDisasterRoster = errors.New("invalid disaster officer roster")
	ErrDisasterQuorum = errors.New("invalid disaster officer quorum")
	ErrDisasterRoot   = errors.New("invalid disaster Site root countersignature")
)

// DisasterAuthorization is the device and capability claim authenticated by
// the Site root and its officer quorum.
type DisasterAuthorization struct {
	ID           [16]byte
	Site         string
	Round        [8]byte
	Keys         KeySet
	Thumbprint   [32]byte
	Capabilities []string
	ValidFrom    uint64
	ValidUntil   uint64
	officers     []disasterOfficerSignature
	rootEd       [64]byte
	rootML       [2420]byte
}

type disasterOfficerSignature struct {
	id        string
	signature [64]byte
}

type disasterOfficer struct {
	id                    string
	key                   [32]byte
	validFrom, validUntil uint64
}

type disasterRoster struct {
	site     string
	required uint64
	issuedAt uint64
	officers []disasterOfficer
}

type disasterLogEntry struct {
	round          [8]byte
	previous       [32]byte
	seq, timestamp uint64
	kind           string
	proof, payload []byte
}

func decodeDisasterAuthorization(wire []byte) (DisasterAuthorization, error) {
	var auth DisasterAuthorization
	if len(wire) > maxDisasterAuthorization {
		return auth, ErrClaim
	}
	r := claimReader{wire: wire}
	r.exact(5, 8, "authorization")
	r.key("v")
	r.exact(0, 1, "v")
	r.key("type")
	r.key("disaster_authorization")
	r.key("target")
	r.exact(5, 5, "target")
	r.key("valid_from")
	auth.ValidFrom = r.head(0, math.MaxUint64, "valid_from")
	r.key("valid_until")
	auth.ValidUntil = r.head(0, math.MaxUint64, "valid_until")
	auth.Capabilities = r.textArray("capabilities", maxScopes, maxScopeBytes)
	auth.Keys = r.keySet("subject_keys")
	r.key("subject_pubkey_thumbprint")
	r.fixedBytes(auth.Thumbprint[:], "subject_pubkey_thumbprint")
	r.key("round_id")
	r.fixedBytes(auth.Round[:], "round_id")
	r.key("site_did")
	auth.Site = r.text(maxDIDBytes, "site_did")
	r.key("issuance_id")
	r.fixedBytes(auth.ID[:], "issuance_id")
	r.key("site_root_sig")
	r.exact(5, 2, "site_root_sig")
	r.key("mldsa")
	r.fixedBytes(auth.rootML[:], "mldsa")
	r.key("ed25519")
	r.fixedBytes(auth.rootEd[:], "ed25519")
	r.key("officer_signatures")
	count := r.head(4, maxDisasterOfficers, "officer_signatures")
	auth.officers = make([]disasterOfficerSignature, count)
	for i := range auth.officers {
		officer := &auth.officers[i]
		r.exact(5, 2, "officer_signature")
		r.key("officer_id")
		officer.id = r.text(maxDisasterOfficerID, "officer_id")
		if officer.id == "" {
			r.fail("officer_id")
		}
		r.key("ed25519_sig")
		r.fixedBytes(officer.signature[:], "ed25519_sig")
	}
	if err := r.finish(); err != nil {
		return DisasterAuthorization{}, err
	}
	if !validDID(auth.Site) || !validScopes(auth.Capabilities) {
		return DisasterAuthorization{}, ErrClaim
	}
	if auth.Thumbprint != auth.Keys.Thumbprint() {
		return DisasterAuthorization{}, ErrThumbprint
	}
	return auth, nil
}

// encodeDisasterAuthorization omits the currently signing role's signature.
// The Site root countersigns the authorization and the supplied officers.
func (auth *DisasterAuthorization) encode(officers, root bool) []byte {
	fields := uint64(6)
	if officers {
		fields++
	}
	if root {
		fields++
	}
	wire := appendHead(nil, 5, fields)
	wire = appendHead(appendText(wire, "v"), 0, 1)
	wire = appendText(appendText(wire, "type"), "disaster_authorization")
	wire = appendHead(appendText(wire, "target"), 5, 5)
	wire = appendHead(appendText(wire, "valid_from"), 0, auth.ValidFrom)
	wire = appendHead(appendText(wire, "valid_until"), 0, auth.ValidUntil)
	wire = appendTextArray(wire, "capabilities", auth.Capabilities)
	wire = appendKeySet(wire, "subject_keys", &auth.Keys)
	wire = appendBytes(appendText(wire, "subject_pubkey_thumbprint"), auth.Thumbprint[:])
	wire = appendBytes(appendText(wire, "round_id"), auth.Round[:])
	wire = appendText(appendText(wire, "site_did"), auth.Site)
	wire = appendBytes(appendText(wire, "issuance_id"), auth.ID[:])
	if root {
		wire = appendHead(appendText(wire, "site_root_sig"), 5, 2)
		wire = appendBytes(appendText(wire, "mldsa"), auth.rootML[:])
		wire = appendBytes(appendText(wire, "ed25519"), auth.rootEd[:])
	}
	if officers {
		wire = appendHead(appendText(wire, "officer_signatures"), 4, uint64(len(auth.officers)))
		for _, officer := range auth.officers {
			wire = appendHead(wire, 5, 2)
			wire = appendText(appendText(wire, "officer_id"), officer.id)
			wire = appendBytes(appendText(wire, "ed25519_sig"), officer.signature[:])
		}
	}
	return wire
}

func decodeDisasterRoster(payload []byte) (disasterRoster, error) {
	r := claimReader{wire: payload}
	r.exact(5, 7, "roster")
	r.key("v")
	r.exact(0, 1, "v")
	r.key("type")
	r.key("disaster_officer_set")
	r.key("officers")
	count := r.head(4, maxDisasterOfficers, "officers")
	roster := disasterRoster{officers: make([]disasterOfficer, count)}
	ids := make(map[string]struct{}, count)
	keys := make(map[[32]byte]struct{}, count)
	for i := range roster.officers {
		officer := &roster.officers[i]
		r.exact(5, 4, "officer")
		r.key("officer_id")
		officer.id = r.text(maxDisasterOfficerID, "officer_id")
		r.key("valid_from")
		officer.validFrom = r.head(0, math.MaxUint64, "valid_from")
		r.key("ed25519_pub")
		r.fixedBytes(officer.key[:], "ed25519_pub")
		r.key("valid_until")
		officer.validUntil = r.head(0, math.MaxUint64, "valid_until")
		_, knownID := ids[officer.id]
		_, knownKey := keys[officer.key]
		if officer.id == "" || knownID || knownKey {
			return disasterRoster{}, ErrDisasterRoster
		}
		ids[officer.id], keys[officer.key] = struct{}{}, struct{}{}
	}
	r.key("quorum_M")
	r.exact(0, count, "quorum_M")
	r.key("quorum_N")
	roster.required = r.head(0, count, "quorum_N")
	r.key("site_did")
	roster.site = r.text(maxDIDBytes, "site_did")
	r.key("issued_at")
	roster.issuedAt = r.head(0, math.MaxUint64, "issued_at")
	if err := r.finish(); err != nil {
		return disasterRoster{}, errors.Join(ErrDisasterRoster, err)
	}
	if roster.required == 0 || !validDID(roster.site) {
		return disasterRoster{}, ErrDisasterRoster
	}
	return roster, nil
}

func (roster disasterRoster) encode() []byte {
	wire := appendHead(nil, 5, 7)
	wire = appendHead(appendText(wire, "v"), 0, 1)
	wire = appendText(appendText(wire, "type"), "disaster_officer_set")
	wire = appendHead(appendText(wire, "officers"), 4, uint64(len(roster.officers)))
	for _, officer := range roster.officers {
		wire = appendHead(wire, 5, 4)
		wire = appendText(appendText(wire, "officer_id"), officer.id)
		wire = appendHead(appendText(wire, "valid_from"), 0, officer.validFrom)
		wire = appendBytes(appendText(wire, "ed25519_pub"), officer.key[:])
		wire = appendHead(appendText(wire, "valid_until"), 0, officer.validUntil)
	}
	wire = appendHead(appendText(wire, "quorum_M"), 0, uint64(len(roster.officers)))
	wire = appendHead(appendText(wire, "quorum_N"), 0, roster.required)
	wire = appendText(appendText(wire, "site_did"), roster.site)
	return appendHead(appendText(wire, "issued_at"), 0, roster.issuedAt)
}

var disasterGenesis = sha256.Sum256([]byte("disaster-log-v1-genesis"))

func decodeDisasterLogEntry(payload []byte) (disasterLogEntry, error) {
	var entry disasterLogEntry
	if len(payload) > maxDisasterEntry {
		return entry, ErrClaim
	}
	r := claimReader{wire: payload}
	r.exact(5, 9, "disaster_log_entry")
	r.key("v")
	r.exact(0, 1, "v")
	r.key("seq")
	entry.seq = r.head(0, math.MaxUint64, "seq")
	r.key("type")
	r.key("disaster_log_entry")
	r.key("payload")
	entry.payload = r.byteString(maxDisasterEntry, "payload")
	r.key("round_id")
	r.fixedBytes(entry.round[:], "round_id")
	r.key("prev_hash")
	r.fixedBytes(entry.previous[:], "prev_hash")
	r.key("timestamp")
	entry.timestamp = r.head(0, math.MaxUint64, "timestamp")
	r.key("entry_type")
	entry.kind = r.text(len("officer_change"), "entry_type")
	r.key("roughtime_proof")
	entry.proof = r.byteString(maxDisasterProof, "roughtime_proof")
	if err := r.finish(); err != nil {
		return disasterLogEntry{}, err
	}
	return entry, nil
}

func (entry disasterLogEntry) encode() []byte {
	wire := appendHead(nil, 5, 9)
	wire = appendHead(appendText(wire, "v"), 0, 1)
	wire = appendHead(appendText(wire, "seq"), 0, entry.seq)
	wire = appendText(appendText(wire, "type"), "disaster_log_entry")
	wire = appendBytes(appendText(wire, "payload"), entry.payload)
	wire = appendBytes(appendText(wire, "round_id"), entry.round[:])
	wire = appendBytes(appendText(wire, "prev_hash"), entry.previous[:])
	wire = appendHead(appendText(wire, "timestamp"), 0, entry.timestamp)
	wire = appendText(appendText(wire, "entry_type"), entry.kind)
	return appendBytes(appendText(wire, "roughtime_proof"), entry.proof)
}

func (entry disasterLogEntry) isRoundOpen() bool {
	return entry.kind == "round_open" && entry.seq == 0 && entry.previous == disasterGenesis && len(entry.payload) == 0
}

// DisasterDeployment is the independently provisioned audience, network and
// SHA-256 of the original canonical officer roster.
type DisasterDeployment struct {
	Audience          [32]byte
	Network           [5]byte
	OfficerGeneration [32]byte
	Round             [8]byte
}

func (p DisasterDeployment) binding(site string, keys KeySet) ([]byte, error) {
	if p.Audience == ([32]byte{}) || !validDID(site) {
		return nil, ErrDisasterScope
	}
	siteHash := sha256.Sum256([]byte(site))
	root := keys.Thumbprint()
	out := make([]byte, 0, 133)
	out = append(out, p.Audience[:]...)
	out = append(out, p.Network[:]...)
	out = append(out, siteHash[:]...)
	out = append(out, root[:]...)
	return append(out, p.OfficerGeneration[:]...), nil
}

func disasterSigningInput(tag string, payload []byte) []byte {
	return append(binary.BigEndian.AppendUint64([]byte(tag), uint64(len(payload))), payload...)
}

func scopedDisasterSigningInput(unscopedTag, scopedTag string, payload, binding []byte) []byte {
	if len(binding) == 0 {
		return disasterSigningInput(unscopedTag, payload)
	}
	out := disasterSigningInput(scopedTag, payload)
	return append(binary.BigEndian.AppendUint64(out, uint64(len(binding))), binding...)
}

// VerifyDisasterAuthorization authenticates a Site's signed round opening,
// officer roster and device authorization at both bounds of the supplied UTC
// interval. Its result does not change the caller's normal checkpoint policy.
func VerifyDisasterAuthorization(wire, rosterWire, roundWire []byte, site string, keys KeySet,
	now roughtime.Interval) (DisasterAuthorization, error) {
	return verifyDisasterAuthorization(wire, rosterWire, roundWire, site, keys, now, nil)
}

// VerifyDisasterAuthorizationScoped requires the expected deployment and a
// mesh.peer-only grant to the device.
func VerifyDisasterAuthorizationScoped(wire, rosterWire, roundWire []byte, site string, keys KeySet,
	now roughtime.Interval, deployment DisasterDeployment) (DisasterAuthorization, error) {
	binding, err := deployment.binding(site, keys)
	if err != nil {
		return DisasterAuthorization{}, err
	}
	auth, err := verifyDisasterAuthorization(wire, rosterWire, roundWire, site, keys, now, binding)
	if err == nil && auth.Round != deployment.Round {
		return DisasterAuthorization{}, ErrDisasterRound
	}
	return auth, err
}

func verifyDisasterAuthorization(wire, rosterWire, roundWire []byte, site string, keys KeySet,
	now roughtime.Interval, binding []byte) (DisasterAuthorization, error) {
	auth, err := decodeDisasterAuthorization(wire)
	if err != nil {
		return DisasterAuthorization{}, err
	}
	if auth.Site != site {
		return DisasterAuthorization{}, ErrIssuer
	}
	if now.EarliestMS > now.LatestMS || now.EarliestMS < auth.ValidFrom || now.LatestMS >= auth.ValidUntil ||
		auth.ValidUntil-auth.ValidFrom > maxDisasterValidity {
		return DisasterAuthorization{}, ErrTime
	}
	rosterEnvelope, err := cose.Decode(rosterWire, cose.Sign1, maxDisasterRoster)
	if err != nil {
		return DisasterAuthorization{}, errors.Join(ErrDisasterRoster, err)
	}
	if !disasterEdPoints(keys.Ed25519[:], rosterEnvelope.EdSignature) {
		return DisasterAuthorization{}, ErrDisasterRoster
	}
	if err := rosterEnvelope.Verify("disaster-officer-set", nil, keys.Ed25519[:], nil); err != nil {
		return DisasterAuthorization{}, errors.Join(ErrDisasterRoster, err)
	}
	roster, err := decodeDisasterRoster(rosterEnvelope.Payload)
	if err != nil {
		return DisasterAuthorization{}, err
	}
	if roster.site != site {
		return DisasterAuthorization{}, ErrDisasterRoster
	}
	if len(binding) != 0 {
		generation := sha256.Sum256(rosterEnvelope.Payload)
		if !bytes.Equal(generation[:], binding[101:]) {
			return DisasterAuthorization{}, ErrDisasterRoster
		}
		if len(auth.Capabilities) != 1 || auth.Capabilities[0] != "mesh.peer" {
			return DisasterAuthorization{}, ErrDisasterScope
		}
	}
	roundEnvelope, err := cose.Decode(roundWire, cose.Sign1, maxDisasterEntry)
	if err != nil {
		return DisasterAuthorization{}, errors.Join(ErrDisasterRound, err)
	}
	if !disasterEdPoints(keys.Ed25519[:], roundEnvelope.EdSignature) {
		return DisasterAuthorization{}, ErrDisasterRound
	}
	if err := roundEnvelope.Verify("disaster-log-entry", binding, keys.Ed25519[:], nil); err != nil {
		return DisasterAuthorization{}, errors.Join(ErrDisasterRound, err)
	}
	opening, err := decodeDisasterLogEntry(roundEnvelope.Payload)
	if err != nil || !opening.isRoundOpen() || opening.round != auth.Round || opening.timestamp > now.EarliestMS {
		return DisasterAuthorization{}, errors.Join(ErrDisasterRound, err)
	}
	if err := auth.verifySiteRoot(keys, binding); err != nil {
		return DisasterAuthorization{}, err
	}
	if err := verifyDisasterQuorum(&auth, roster, now, binding); err != nil {
		return DisasterAuthorization{}, err
	}
	return auth, nil
}

func (auth *DisasterAuthorization) verifySiteRoot(keys KeySet, binding []byte) error {
	message := scopedDisasterSigningInput(disasterRootTag, disasterScopedRootTag, auth.encode(true, false), binding)
	mlKey, err := mldsa.NewPublicKey(mldsa.MLDSA44(), keys.MLDSA[:])
	if err != nil {
		return errors.Join(ErrDisasterRoot, err)
	}
	if !disasterEdPoints(keys.Ed25519[:], auth.rootEd[:]) ||
		!ed25519.Verify(keys.Ed25519[:], message, auth.rootEd[:]) ||
		mldsa.Verify(mlKey, message, auth.rootML[:], nil) != nil {
		return ErrDisasterRoot
	}
	return nil
}

func verifyDisasterQuorum(auth *DisasterAuthorization, roster disasterRoster, now roughtime.Interval, binding []byte) error {
	if uint64(len(auth.officers)) < roster.required {
		return ErrDisasterQuorum
	}
	officers := make(map[string]disasterOfficer, len(roster.officers))
	for _, officer := range roster.officers {
		officers[officer.id] = officer
	}
	input := scopedDisasterSigningInput(disasterOfficerTag, disasterScopedOfficerTag, auth.encode(false, false), binding)
	for _, signature := range auth.officers {
		officer, ok := officers[signature.id]
		if !ok || now.EarliestMS < officer.validFrom || now.LatestMS > officer.validUntil ||
			!disasterEdPoints(officer.key[:], signature.signature[:]) ||
			!ed25519.Verify(officer.key[:], input, signature.signature[:]) {
			return ErrDisasterQuorum
		}
		delete(officers, signature.id)
	}
	return nil
}

// disasterEdPoints matches the Rust strict verifier's rejection of small-order
// public keys and signature points before the Ed25519 equation is checked.
func disasterEdPoints(public, signature []byte) bool {
	if len(signature) != ed25519.SignatureSize {
		return false
	}
	for _, encoded := range [][]byte{public, signature[:32]} {
		point, err := new(edwards25519.Point).SetBytes(encoded)
		if err != nil || new(edwards25519.Point).MultByCofactor(point).Equal(edwards25519.NewIdentityPoint()) == 1 {
			return false
		}
	}
	return true
}
