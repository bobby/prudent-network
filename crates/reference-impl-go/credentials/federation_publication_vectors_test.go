package credentials

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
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
		Name        string `json:"name"`
		OffsetMS    uint64 `json:"offset_ms"`
		Unavailable []int  `json:"unavailable"`
		Omitted     []int  `json:"omitted"`
		Want        string `json:"want"`
		Pulls       []int  `json:"pulls"`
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
			} else {
				w.Write(published[site])
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	cache, err := NewPublicationCache(resolver, script.AgeMS)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewMembershipVerifier(map[string]KeySet{"did:web:a.example": keys["did:web:a.example"]},
		CredentialLogPin{Origin: floor.Origin, ID: pin.LogID()})
	if err != nil {
		t.Fatal(err)
	}
	envelopes := map[string][]byte{}
	for i := range 5 {
		wire := read(fmt.Sprintf("status-%d.cose", i))
		env, err := cose.Decode(wire, cose.Sign1, maxStatusEnvelopeBytes)
		if err != nil {
			t.Fatal(err)
		}
		claim, err := DecodeStatusBucketClaim(env.Payload)
		if err != nil {
			t.Fatal(err)
		}
		envelopes[claim.URL] = wire
	}
	sources := NewMembershipSources(
		func(ref transparency.CheckpointReference) (transparency.CheckpointReceipt, error) {
			receipt := checkpoint.Receipt()
			if ref != receipt.Reference() {
				return transparency.CheckpointReceipt{}, ErrCredentialReceipt
			}
			return receipt, nil
		},
		func(issuer string, reference StatusReference, now uint64) (StatusObservation, error) {
			return VerifyStatusBucket(envelopes[reference.URL], issuer, reference, keys[issuer].Ed25519, now, nil)
		},
	)
	expected := map[string]error{
		"allow": nil, "no-live-publication": ErrNoLivePublication,
		"publication-mismatch": ErrChainPublication, "publication-unavailable": ErrPublicationUnavailable,
		"status-expired": ErrTime,
	}
	for _, step := range script.Steps {
		t.Run(step.Name, func(t *testing.T) {
			want, found := expected[step.Want]
			if !found {
				t.Fatalf("unknown expected decision %q", step.Want)
			}
			mu.Lock()
			unavailable, omitted, pulls = step.Unavailable, step.Omitted, nil
			mu.Unlock()
			clock := func() (uint64, error) { return script.NowMS + step.OffsetMS, nil }
			result, err := verifier.VerifyWithCachedPublication(t.Context(), presentation, nil, sources, cache, clock)
			if !errors.Is(err, want) {
				t.Fatalf("decision %q: %v", step.Want, err)
			}
			if want == nil && (result.Member.Issuer != script.Issuer || !slices.Equal(result.Scopes, script.GrantedScopes) || result.ValidUntilMS != script.NowMS+script.StatusValidityMS) {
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
