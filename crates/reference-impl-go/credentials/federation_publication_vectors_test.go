package credentials

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
)

type federationDecisionCorpus struct {
	NowMS            uint64   `json:"now_ms"`
	AgeMS            uint64   `json:"publication_age_ms"`
	StatusValidityMS uint64   `json:"status_validity_ms"`
	Issuer           string   `json:"issuer"`
	GrantedScopes    []string `json:"granted_scopes"`
	Steps            []struct {
		Name                 string `json:"name"`
		OffsetMS             uint64 `json:"offset_ms"`
		Unavailable          []int  `json:"unavailable"`
		Omitted              []int  `json:"omitted"`
		Want                 string `json:"want"`
		Pulls                []int  `json:"pulls"`
		Reset                bool   `json:"reset"`
		Delta                bool   `json:"delta"`
		Renewed              bool   `json:"renewed"`
		Revoked              []int  `json:"revoked"`
		Clear                []int  `json:"clear"`
		ReplacementPublished bool   `json:"replacement_published"`
		Replacement          bool   `json:"replacement"`
	} `json:"decisions"`
}

func TestFederationPublicationCorpus(t *testing.T) {
	read := func(name string) []byte { return readPublicationFixture(t, name) }
	var script federationDecisionCorpus
	if err := json.Unmarshal(read("decisions.json"), &script); err != nil {
		t.Fatal(err)
	}
	if len(script.Steps) == 0 {
		t.Fatal("empty federation decision corpus")
	}
	presentation, keys := regenerateFederationPublicationCorpus(t, script.NowMS, script.StatusValidityMS)
	var floor federationPublicationFloor
	if err := json.Unmarshal(read("checkpoint-floor.json"), &floor); err != nil {
		t.Fatal(err)
	}
	pin, err := transparency.NewCheckpointPin(floor.Origin, string(bytes.TrimSpace(read("checkpoint-verifier-key.txt"))))
	if err != nil {
		t.Fatal(err)
	}
	parseDigest := func(encoded string) [32]byte {
		t.Helper()
		digest, err := hex.DecodeString(encoded)
		if err != nil || len(digest) != 32 {
			t.Fatalf("invalid checkpoint digest: %v", err)
		}
		return [32]byte(digest)
	}
	pinnedFloor := transparency.CheckpointFloor{
		Origin: floor.Origin, LogID: parseDigest(floor.LogID), RootHash: parseDigest(floor.RootHash),
		TreeSize: floor.TreeSize, ObservedAtSeconds: floor.ObservedAt,
	}
	checkpoint, err := pin.Restore(read("checkpoint.note"), pinnedFloor)
	if err != nil {
		t.Fatal(err)
	}

	hosts := []string{"a.example", "b.example", "c.example"}
	var published, empty [3][]byte
	for i := range hosts {
		published[i] = read(fmt.Sprintf("published-%d.cbor", i))
		empty[i] = read(fmt.Sprintf("empty-%d.cbor", i))
	}
	replacementPublication := read("replacement-publication.cbor")
	replacement, err := DecodePresentation(presentation)
	if err != nil {
		t.Fatal(err)
	}
	replacement.Chain[1] = read("replacement-link.cbor")
	replacementPresentation, err := replacement.Encode()
	if err != nil {
		t.Fatal(err)
	}
	var replacementPublished bool
	var mu sync.Mutex
	var unavailable, omitted, pulls []int
	resolver := newLoopbackDIDResolver(t, hosts, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		site := slices.Index(hosts, r.Host)
		mu.Lock()
		defer mu.Unlock()
		if site < 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/.well-known/did.json":
			fmt.Fprintf(w, `{"id":%q,"service":[{"id":"#bundle","type":"XSiteTrustBundle","serviceEndpoint":%q}]}`,
				"did:web:"+r.Host, "https://"+r.Host+"/bundle")
		case "/bundle":
			pulls = append(pulls, site)
			if slices.Contains(unavailable, site) {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if slices.Contains(omitted, site) {
				w.Write(empty[site])
			} else if site == 1 && replacementPublished {
				w.Write(replacementPublication)
			} else {
				w.Write(published[site])
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	newCache := func() *PublicationCache {
		t.Helper()
		cache, err := NewPublicationCache(resolver, script.AgeMS)
		if err != nil {
			t.Fatal(err)
		}
		return cache
	}
	cache := newCache()
	verifier, err := NewMembershipVerifier(map[string]KeySet{"did:web:a.example": keys["did:web:a.example"]},
		CredentialLogPin{Origin: floor.Origin, ID: pin.LogID()})
	if err != nil {
		t.Fatal(err)
	}
	var urls [6]string
	envelopes := map[string][]byte{}
	observations := map[string]StatusObservation{}
	for i := range urls {
		wire := read(fmt.Sprintf("status-%d.cose", i))
		env, err := cose.Decode(wire, cose.Sign1, maxStatusEnvelopeBytes)
		if err != nil {
			t.Fatal(err)
		}
		claim, err := DecodeStatusBucketClaim(env.Payload)
		if err != nil {
			t.Fatal(err)
		}
		urls[i] = claim.URL
		envelopes[claim.URL] = wire
	}
	selectStatuses := func(kind string, ids []int) {
		for _, i := range ids {
			envelopes[urls[i]] = read(fmt.Sprintf("%s-%d.cose", kind, i))
		}
	}
	all := []int{0, 1, 2, 3, 4, 5}
	delta := read("delta.cbor")
	sources := NewMembershipSources(
		func(ref transparency.CheckpointReference) (transparency.CheckpointReceipt, error) {
			receipt := checkpoint.Receipt()
			if ref != receipt.Reference() {
				return transparency.CheckpointReceipt{}, ErrCredentialReceipt
			}
			return receipt, nil
		},
		func(issuer string, reference StatusReference, now uint64) (StatusObservation, error) {
			var previous *StatusObservation
			if retained, ok := observations[reference.URL]; ok {
				previous = &retained
			}
			current, err := VerifyStatusBucket(envelopes[reference.URL], issuer, reference, keys[issuer].Ed25519, now, previous)
			if err == nil {
				observations[reference.URL] = current
			}
			return current, err
		},
	)
	expected := map[string]error{
		"allow": nil, "no-live-publication": ErrNoLivePublication,
		"publication-mismatch": ErrChainPublication, "publication-unavailable": ErrPublicationUnavailable,
		"status-expired": ErrTime, "status-rollback": ErrStatusRollback,
	}
	revokedEvidence := map[string]string{
		"revoked-member": "member evidence:", "revoked-link-0": "link 0:",
		"revoked-link-1": "link 1:", "revoked-link-2": "link 2:",
		"revoked-group": "group 0:", "revoked-delta": "delta 0:",
	}
	deadline := script.NowMS + script.StatusValidityMS
	for _, step := range script.Steps {
		t.Run(step.Name, func(t *testing.T) {
			if step.Reset {
				cache = newCache()
				selectStatuses("status", all)
				clear(observations)
				deadline = script.NowMS + script.StatusValidityMS
			}
			if step.Renewed {
				selectStatuses("renewed", all)
				deadline += script.StatusValidityMS
			}
			selectStatuses("revoked", step.Revoked)
			selectStatuses("status", step.Clear)
			want, found := expected[step.Want]
			revoked, isRevoked := revokedEvidence[step.Want]
			if isRevoked {
				want, found = ErrMembershipRevoked, true
			}
			if !found {
				t.Fatalf("unknown expected decision %q", step.Want)
			}
			mu.Lock()
			unavailable, omitted, pulls = step.Unavailable, step.Omitted, nil
			replacementPublished = step.ReplacementPublished
			mu.Unlock()
			clock := func() (uint64, error) { return script.NowMS + step.OffsetMS, nil }
			var deltas [][]byte
			scopes := script.GrantedScopes
			if step.Delta {
				deltas = [][]byte{delta}
				scopes = []string{"mesh.peer"}
			}
			candidate := presentation
			if step.Replacement {
				candidate = replacementPresentation
			}
			result, err := verifier.VerifyWithCachedPublication(t.Context(), candidate, deltas, sources, cache, clock)
			if !errors.Is(err, want) || (isRevoked && !strings.HasPrefix(err.Error(), revoked)) {
				t.Fatalf("decision %q: %v", step.Want, err)
			}
			if want == nil && (result.Member.Issuer != script.Issuer || !slices.Equal(result.Scopes, scopes) || result.ValidUntilMS != deadline) {
				t.Fatalf("unexpected granted scopes, issuer or deadline: %v, %s, %d", result.Scopes, result.Member.Issuer, result.ValidUntilMS)
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(pulls, step.Pulls) {
				t.Fatalf("pulls = %v, expected %v", pulls, step.Pulls)
			}
		})
	}
}
