//go:build linux || darwin

package credentials

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/roughtime"
)

const httpsStatusCorpus = "../../../spec/vectors/status-list/https-refresh"

var regenerateHTTPSStatus = flag.Bool("regenerate-https-status", false, "write shared HTTPS status witnesses")

type httpsStatusSweepCorpus struct {
	NowMS  uint64 `json:"now_ms"`
	Nebula struct {
		DeploymentByte byte   `json:"deployment_byte"`
		WithdrawalName string `json:"withdrawal_name"`
		Targets        []struct {
			SubjectByte byte `json:"subject_byte"`
			References  []struct {
				Issuer string `json:"issuer"`
				StatusReference
			} `json:"references"`
		} `json:"targets"`
	} `json:"nebula"`
	Sweeps []struct {
		Name                string    `json:"name"`
		Earliest            uint64    `json:"earliest_offset_ms"`
		Latest              uint64    `json:"latest_offset_ms"`
		Responses           [2]string `json:"responses"`
		Observed            int       `json:"observed"`
		ACurrent            string    `json:"a_current"`
		BGeneration         uint64    `json:"b_generation"`
		BExpiryOffsetMS     uint64    `json:"b_expiry_offset_ms"`
		ARetainedRevocation bool      `json:"a_retained_revocation"`
	} `json:"sweeps"`
}

func TestHTTPSStatusSweepCorpus(t *testing.T) {
	read := func(name string) []byte {
		t.Helper()
		wire, err := os.ReadFile(filepath.Join(httpsStatusCorpus, name))
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	var script httpsStatusSweepCorpus
	if err := json.Unmarshal(read("sweeps.json"), &script); err != nil {
		t.Fatal(err)
	}
	if len(script.Sweeps) == 0 {
		t.Fatal("empty HTTPS status corpus")
	}
	hosts := []string{"a.example", "b.example"}
	issuers := [2]string{"did:web:a.example", "did:web:b.example"}
	refs := [2]StatusReference{{URL: "https://a.example/status/0.cbor"}, {URL: "https://b.example/status/0.cbor"}}
	now := script.NowMS
	pins, fixtures := produceHTTPSStatusCorpus(t, now, issuers, refs)

	var mu sync.Mutex
	var selected [2]string
	var requests []int
	loopback := newLoopbackDIDResolver(t, hosts, http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		host := slices.Index(hosts, request.Host)
		if host < 0 || request.URL.Path != "/status/0.cbor" {
			t.Errorf("unexpected catalogue request %s%s", request.Host, request.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		mu.Lock()
		requests = append(requests, host)
		name := selected[host]
		mu.Unlock()
		switch name {
		case "unavailable":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "redirect":
			http.Redirect(w, request, "/not-followed", http.StatusFound)
		case "oversized":
			w.(http.Flusher).Flush()
			w.Write(make([]byte, maxStatusEnvelopeBytes+1))
		default:
			wire, exists := fixtures[name]
			if !exists {
				t.Errorf("unknown fixture response %q", name)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Write(wire)
		}
	}))

	private := t.TempDir()
	if err := os.Chmod(private, 0700); err != nil {
		t.Fatal(err)
	}
	floor, err := InitializeStatusHistory(private, [32]byte{0x34})
	if err != nil {
		t.Fatal(err)
	}
	history, err := OpenStatusHistory(private, pins, floor)
	if err != nil {
		t.Fatal(err)
	}
	defer history.Close()
	transport := loopback.client.Transport.(*http.Transport)
	seeds := []AdmissionSnapshotBucket{
		{URL: refs[0].URL, Envelope: fixtures["base-a.cose"]},
		{URL: refs[1].URL, Envelope: fixtures["base-b.cose"]},
	}
	source, err := NewHTTPSStatusSource(seeds, history, transport.TLSClientConfig.RootCAs)
	if err != nil {
		t.Fatal(err)
	}
	sourceTransport := source.client.Transport.(*http.Transport)
	sourceTransport.DialContext = transport.DialContext
	t.Cleanup(sourceTransport.CloseIdleConnections)

	deployment := [32]byte(bytes.Repeat([]byte{script.Nebula.DeploymentByte}, 32))
	targets := make([]RecordedNebulaTarget, 0, len(script.Nebula.Targets))
	for _, target := range script.Nebula.Targets {
		record := RecordedNebulaTarget{Subject: [32]byte(bytes.Repeat([]byte{target.SubjectByte}, 32))}
		for _, ref := range target.References {
			record.References = append(record.References, NebulaWithdrawalReference{ref.Issuer, ref.StatusReference})
		}
		targets = append(targets, record)
	}
	genesis := floor
	for _, sweep := range script.Sweeps {
		t.Run(sweep.Name, func(t *testing.T) {
			mu.Lock()
			selected, requests = sweep.Responses, nil
			mu.Unlock()
			interval := roughtime.Interval{EarliestMS: now + sweep.Earliest, LatestMS: now + sweep.Latest}
			next, summary, err := source.Refresh(t.Context(), floor, func() (roughtime.Interval, error) { return interval, nil })
			want := StatusRefreshSummary{Observed: sweep.Observed, Unavailable: 2 - sweep.Observed}
			if err != nil || summary != want {
				t.Fatalf("refresh = %+v, %v; expected %+v", summary, err, want)
			}
			if (floor == next) != (sweep.Observed == 0) {
				t.Fatalf("unexpected exact floor change for %+v", summary)
			}
			floor = next

			a, err := source.CurrentObservation(floor, issuers[0], refs[0], interval)
			if sweep.ACurrent == "expired" {
				if !errors.Is(err, ErrTime) {
					t.Fatalf("expired status remained usable: %v", err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				revoked, err := a.Revoked(issuers[0], refs[0], interval.EarliestMS)
				if err != nil || revoked != (sweep.ACurrent == "revoked") {
					t.Fatalf("A status %s: %v, %v", sweep.ACurrent, revoked, err)
				}
			}
			b, err := source.CurrentObservation(floor, issuers[1], refs[1], interval)
			if err != nil || b.claim.Generation != sweep.BGeneration || b.claim.ValidUntilMS != script.NowMS+sweep.BExpiryOffsetMS {
				t.Fatalf("B generation and expiry = %d, %d, %v", b.claim.Generation, b.claim.ValidUntilMS, err)
			}
			_, err = history.RetainedCeiling(floor, issuers[0], refs[0], interval.EarliestMS)
			if errors.Is(err, ErrStatusKnownRevoked) != sweep.ARetainedRevocation || (err != nil && !errors.Is(err, ErrStatusKnownRevoked)) {
				t.Fatalf("A retained revocation: %v", err)
			}
			reconciled, err := history.ReconcileNebulaWithdrawals(floor, deployment, targets, interval)
			if err != nil || reconciled.UnavailableReferences != 4 {
				t.Fatalf("reconciliation: %+v, %v", reconciled, err)
			}
			var markers []NebulaRemovalMarker
			if sweep.ARetainedRevocation {
				markers = []NebulaRemovalMarker{{script.Nebula.WithdrawalName, hex.EncodeToString(deployment[:]), interval.LatestMS}}
			}
			if !slices.Equal(reconciled.Markers, markers) {
				t.Fatalf("withdrawals = %+v, want %+v", reconciled.Markers, markers)
			}
			if result, err := history.ReconcileNebulaWithdrawals(genesis, deployment, targets, interval); !errors.Is(err, ErrStatusHistoryContinuity) || len(result.Markers) != 0 {
				t.Fatalf("rollback reconciliation = %+v, %v", result, err)
			}
			mu.Lock()
			defer mu.Unlock()
			slices.Sort(requests)
			if !slices.Equal(requests, []int{0, 1}) {
				t.Fatalf("requested buckets = %v", requests)
			}
		})
	}
}

func produceHTTPSStatusCorpus(t *testing.T, now uint64, issuers [2]string, refs [2]StatusReference) (map[string][32]byte, map[string][]byte) {
	t.Helper()
	clear := "1f8b08000000000000ff6300008def02d201000000"
	revoked := "1f8b08000000000000ff6b0000ad6cba3f01000000"
	pins := make(map[string][32]byte)
	fixtures := make(map[string][]byte)
	for _, fixture := range []struct {
		name                        string
		site                        int
		generation, issued, expires uint64
		compressed                  string
	}{
		{"base-a.cose", 0, 0, now, now + 10_000, clear},
		{"base-b.cose", 1, 0, now, now + 10_000, clear},
		{"revoked-a.cose", 0, 1, now + 100, now + 10_000, revoked},
		{"next-a.cose", 0, 2, now + 300, now + 10_000, revoked},
		{"next-b.cose", 1, 1, now + 300, now + 20_000, clear},
	} {
		signer, _, key := fixtureKeys(t, byte(0x91+fixture.site))
		issuer, url := issuers[fixture.site], refs[fixture.site].URL
		pins[issuer] = key.Ed25519
		compressed, err := hex.DecodeString(fixture.compressed)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := (StatusBucketClaim{
			Issuer: issuer, URL: url, Size: 8, Generation: fixture.generation,
			IssuedAtMS: fixture.issued, ValidUntilMS: fixture.expires, Compressed: compressed,
		}).Encode()
		if err != nil {
			t.Fatal(err)
		}
		envelope, err := cose.Sign(cose.Sign1, payload, "status-bucket", nil, signer, nil)
		if err != nil {
			t.Fatal(err)
		}
		want, err := envelope.Encode()
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(httpsStatusCorpus, fixture.name)
		if *regenerateHTTPSStatus {
			if err := os.WriteFile(path, want, 0644); err != nil {
				t.Fatal(err)
			}
		}
		wire, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(wire, want) {
			t.Fatalf("%s drift from Go producer: %v", path, err)
		}
		fixtures[fixture.name] = wire
	}
	return pins, fixtures
}
