// Test-only ADR-0100 wire and raw-signature oracle. This does not implement
// membership status, federation policy or the full credential peer (#74).
package cose

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"unicode/utf8"
)

const racDir = "../../../spec/vectors/reaffirmation"

var errFlat = errors.New("invalid bounded flat RAC map")

type flatValue struct {
	kind   byte
	data   []byte
	number uint64
}
type flatReader struct {
	wire []byte
	pos  int
}

func (r *flatReader) head() (byte, uint64, error) {
	if r.pos >= len(r.wire) {
		return 0, 0, errFlat
	}
	b := r.wire[r.pos]
	r.pos++
	n := uint64(b & 31)
	major := b >> 5
	if n < 24 {
		return major, n, nil
	}
	width := 0
	switch n {
	case 24:
		width = 1
	case 25:
		width = 2
	case 26:
		width = 4
	case 27:
		width = 8
	default:
		return 0, 0, errFlat
	}
	if width > len(r.wire)-r.pos {
		return 0, 0, errFlat
	}
	n = 0
	for _, v := range r.wire[r.pos : r.pos+width] {
		n = n<<8 | uint64(v)
	}
	r.pos += width
	if (width == 1 && n < 24) || (width == 2 && n <= 255) || (width == 4 && n <= 65535) || (width == 8 && n <= 0xffffffff) {
		return 0, 0, errFlat
	}
	return major, n, nil
}
func (r *flatReader) value() (flatValue, error) {
	kind, n, err := r.head()
	if err != nil {
		return flatValue{}, err
	}
	if kind == 0 || (kind == 7 && (n == 20 || n == 21)) {
		return flatValue{kind: kind, number: n}, nil
	}
	if (kind != 2 && kind != 3) || n > 256 || n > uint64(len(r.wire)-r.pos) {
		return flatValue{}, errFlat
	}
	data := r.wire[r.pos : r.pos+int(n)]
	r.pos += int(n)
	if kind == 3 && !utf8.Valid(data) {
		return flatValue{}, errFlat
	}
	return flatValue{kind: kind, data: data}, nil
}
func flat(wire []byte) (map[string]flatValue, error) {
	if len(wire) > 4096 {
		return nil, errFlat
	}
	r := flatReader{wire: wire}
	kind, count, err := r.head()
	if err != nil || kind != 5 || count > 10 {
		return nil, errFlat
	}
	out := make(map[string]flatValue, int(count))
	var previous []byte
	for i := uint64(0); i < count; i++ {
		start := r.pos
		key, e := r.value()
		if e != nil || key.kind != 3 {
			return nil, errFlat
		}
		encoded := wire[start:r.pos]
		if i > 0 && bytes.Compare(previous, encoded) >= 0 {
			return nil, errFlat
		}
		previous = encoded
		value, e := r.value()
		if e != nil {
			return nil, e
		}
		out[string(key.data)] = value
	}
	if r.pos != len(wire) {
		return nil, errFlat
	}
	return out, nil
}
func racMap(wire []byte, typ string, shape map[string]int) (map[string]flatValue, error) {
	values, err := flat(wire)
	if err != nil || len(values) != len(shape)+2 {
		return nil, errFlat
	}
	if values["v"].kind != 0 || values["v"].number != 1 || values["type"].kind != 3 || string(values["type"].data) != typ {
		return nil, errFlat
	}
	for name, size := range shape {
		v, ok := values[name]
		if !ok {
			return nil, errFlat
		}
		if size == 0 {
			if v.kind != 0 {
				return nil, errFlat
			}
		} else if size < 0 {
			if v.kind != 3 || len(v.data) == 0 || len(v.data) > 256 || !strings.HasPrefix(string(v.data), "did:web:") {
				return nil, errFlat
			}
		} else if v.kind != 2 || len(v.data) != size {
			return nil, errFlat
		}
	}
	return values, nil
}

var requestShape = map[string]int{"vc_id": 16, "credential_digest": 32, "subject_pubkey_thumbprint": 32, "member_timestamp": 0, "target_site_did": -1}
var challengeShape = map[string]int{"challenge_id": 16, "nonce": 16, "site_timestamp": 0, "valid_until": 0, "authority_valid_until": 0, "vc_id": 16, "credential_digest": 32, "site_did": -1}
var proofShape = map[string]int{"challenge_id": 16, "member_sig": 64}
var racShape = map[string]int{"rac_id": 16, "vc_id_ref": 16, "credential_digest": 32, "issued_at": 0, "valid_until": 0, "issuer_did": -1}

func rawProofDigest(c map[string]flatValue, sitePublic []byte) [32]byte {
	input := []byte("prudent-rac-proof-v1\x00")
	for _, name := range []string{"challenge_id", "nonce", "site_timestamp", "valid_until", "authority_valid_until", "vc_id", "credential_digest", "site_did"} {
		data := c[name].data
		if c[name].kind == 0 {
			data = binary.BigEndian.AppendUint64(nil, c[name].number)
		}
		input = binary.BigEndian.AppendUint32(input, uint32(len(data)))
		input = append(input, data...)
	}
	input = binary.BigEndian.AppendUint32(input, uint32(len(sitePublic)))
	input = append(input, sitePublic...)
	return sha256.Sum256(input)
}
func encodeProof(id, sig []byte) []byte {
	// Independently order the four canonical map keys, with literal v=1.
	fields := map[string]flatValue{"v": {kind: 0, number: 1}, "type": {kind: 3, data: []byte("reaffirm_proof")}, "challenge_id": {kind: 2, data: id}, "member_sig": {kind: 2, data: sig}}
	keys := []string{"v", "type", "challenge_id", "member_sig"}
	sort.Slice(keys, func(i, j int) bool {
		return bytes.Compare(item(nil, 0x60, []byte(keys[i])), item(nil, 0x60, []byte(keys[j]))) < 0
	})
	wire := []byte{0xa4}
	for _, key := range keys {
		wire = item(wire, 0x60, []byte(key))
		v := fields[key]
		if v.kind == 0 {
			wire = append(wire, 1)
		} else {
			wire = item(wire, v.kind<<5, v.data)
		}
	}
	return wire
}
func racFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(racDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}
func TestIndependentReaffirmationBinding(t *testing.T) {
	metadata := map[string][]byte{}
	for _, line := range strings.Split(string(racFixture(t, "synthetic-witness.tsv")), "\n") {
		if line == "" {
			continue
		}
		row := strings.Split(line, "\t")
		if len(row) != 2 {
			t.Fatal("manifest")
		}
		metadata[row[0]] = unhex(t, row[1])
	}
	memberWire := racFixture(t, "positive/member.cbor")
	member, err := Decode(memberWire, Hybrid44, 65536)
	if err != nil {
		t.Fatal(err)
	}
	if err = member.Verify("member-vc", nil, metadata["site_ed25519"], metadata["site_mldsa44"]); err != nil {
		t.Fatal(err)
	}
	content := []byte("prudent-member-credential-v1\x00")
	content = binary.BigEndian.AppendUint32(content, uint32(len(memberWire)))
	content = append(content, memberWire...)
	digest := sha256.Sum256(content)
	if !bytes.Equal(digest[:], metadata["credential_digest"]) {
		t.Fatal("credential digest drift")
	}
	request, err := racMap(racFixture(t, "positive/request.cbor"), "reaffirm_request", requestShape)
	if err != nil {
		t.Fatal(err)
	}
	challengeEnvelope, err := Decode(racFixture(t, "positive/challenge.cbor"), Sign1, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if err = challengeEnvelope.Verify("reaffirmation-challenge", nil, metadata["site_ed25519"], nil); err != nil {
		t.Fatal(err)
	}
	challenge, err := racMap(challengeEnvelope.Payload, "reaffirm_challenge", challengeShape)
	if err != nil {
		t.Fatal(err)
	}
	proofWire := racFixture(t, "positive/proof.cbor")
	proof, err := racMap(proofWire, "reaffirm_proof", proofShape)
	if err != nil {
		t.Fatal(err)
	}
	hash := rawProofDigest(challenge, metadata["site_ed25519"])
	if !bytes.Equal(hash[:], metadata["proof_digest"]) {
		t.Fatal("raw preimage drift (tag, field order or individual timestamp prefixes)")
	}
	if !ed25519.Verify(metadata["member_ed25519"], hash[:], proof["member_sig"].data) {
		t.Fatal("member proof did not verify")
	}
	if !bytes.Equal(request["credential_digest"].data, digest[:]) || !bytes.Equal(challenge["credential_digest"].data, digest[:]) || !bytes.Equal(proof["challenge_id"].data, challenge["challenge_id"].data) {
		t.Fatal("binding mismatch")
	}
	// Go's standard Ed25519 independently regenerates the synthetic member proof.
	key := ed25519.NewKeyFromSeed(metadata["synthetic_member_ed_seed"])
	if !bytes.Equal(key.Public().(ed25519.PublicKey), metadata["member_ed25519"]) {
		t.Fatal("synthetic key mismatch")
	}
	if !bytes.Equal(encodeProof(challenge["challenge_id"].data, ed25519.Sign(key, hash[:])), proofWire) {
		t.Fatal("reciprocal proof bytes differ")
	}
	for _, field := range []string{"challenge_id", "nonce", "site_timestamp", "valid_until", "authority_valid_until", "vc_id", "credential_digest", "site_did"} {
		original := challenge[field]
		changed := original
		if changed.kind == 0 {
			changed.number++
		} else {
			changed.data = bytes.Clone(original.data)
			changed.data[0] ^= 1
		}
		challenge[field] = changed
		wrong := rawProofDigest(challenge, metadata["site_ed25519"])
		if ed25519.Verify(metadata["member_ed25519"], wrong[:], proof["member_sig"].data) {
			t.Fatal("unbound field", field)
		}
		challenge[field] = original
	}
	wrongSite := bytes.Clone(metadata["site_ed25519"])
	wrongSite[0] ^= 1
	wrongContext := rawProofDigest(challenge, wrongSite)
	if ed25519.Verify(metadata["member_ed25519"], wrongContext[:], proof["member_sig"].data) {
		t.Fatal("unbound Site key")
	}
	for _, name := range []string{"request-legacy", "request-extra-field", "proof-legacy", "proof-extra-field"} {
		typ, shape := "reaffirm_request", requestShape
		if strings.HasPrefix(name, "proof") {
			typ, shape = "reaffirm_proof", proofShape
		}
		if _, err := racMap(racFixture(t, "negative/"+name+".cbor"), typ, shape); err == nil {
			t.Fatal("old/extra-field map accepted", name)
		}
	}
	for _, name := range []string{"challenge-legacy", "challenge-extra-field", "rac-legacy", "rac-extra-field", "rac-overlong", "rac-empty-interval"} {
		envelope, err := Decode(racFixture(t, "negative/"+name+".cbor"), Sign1, 4096)
		if err != nil {
			t.Fatal(err)
		}
		purpose, typ, shape := "reaffirmation", "reaffirmation_credential", racShape
		if strings.HasPrefix(name, "challenge") {
			purpose, typ, shape = "reaffirmation-challenge", "reaffirm_challenge", challengeShape
		}
		if err = envelope.Verify(purpose, nil, metadata["site_ed25519"], nil); err != nil {
			t.Fatal("negative must have valid Site signature", err)
		}
		values, err := racMap(envelope.Payload, typ, shape)
		if name == "rac-overlong" || name == "rac-empty-interval" {
			if err != nil {
				t.Fatal("interval negative must be shape-valid", err)
			}
			issued, until := values["issued_at"].number, values["valid_until"].number
			if until > issued && until-issued <= 86400000 {
				t.Fatal("invalid RAC interval accepted", name)
			}
		} else if err == nil {
			t.Fatal("legacy signed shape accepted", name)
		}
	}
}
