//go:build linux || darwin

package credentials

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/roughtime"
)

func TestHTTPSStatusRefreshIsolatesBucketsAndCommitsAnExactFloor(t *testing.T) {
	const (
		now    = 1_750_000_000_000
		issuer = "did:web:site-a.example"
	)
	point := func(ms uint64) roughtime.Interval {
		return roughtime.Interval{EarliestMS: ms, LatestMS: ms}
	}
	var mu sync.Mutex
	type response struct {
		code  int
		body  []byte
		chunk bool
	}
	responses := map[string]response{}
	var requests int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		requests++
		if req.Method != http.MethodGet || req.Header.Get("Authorization") != "" || req.Header.Get("Cookie") != "" {
			t.Error("refresh sent a member-specific request")
		}
		res, exists := responses[req.URL.Path]
		if !exists {
			t.Errorf("unexpected status request %q", req.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if res.code == http.StatusFound {
			http.Redirect(w, req, "/redirect-target", http.StatusFound)
			return
		}
		w.WriteHeader(res.code)
		if res.chunk {
			w.(http.Flusher).Flush()
		}
		w.Write(res.body)
	}))
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())

	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	floor, err := InitializeStatusHistory(directory, [32]byte{0x23})
	if err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x29}, ed25519.SeedSize))
	pin := [32]byte(key.Public().(ed25519.PublicKey))
	history, err := OpenStatusHistory(directory, map[string][32]byte{issuer: pin}, floor)
	if err != nil {
		t.Fatal(err)
	}
	defer history.Close()

	refA := StatusReference{URL: server.URL + "/a", Bucket: 1}
	refB := StatusReference{URL: server.URL + "/b", Bucket: 2}
	signed := func(ref StatusReference, generation, issued, deadline uint64, revoke bool) []byte {
		t.Helper()
		compressed := "1f8b08000000000000ff6300008def02d201000000"
		if revoke {
			compressed = "1f8b08000000000000ff6b0000ad6cba3f01000000"
		}
		bits, err := hex.DecodeString(compressed)
		if err != nil {
			t.Fatal(err)
		}
		claim, err := (StatusBucketClaim{
			Issuer: issuer, URL: ref.URL, Bucket: ref.Bucket, Size: 8,
			IssuedAtMS: issued, ValidUntilMS: deadline, Generation: generation, Compressed: bits,
		}).Encode()
		if err != nil {
			t.Fatal(err)
		}
		envelope, err := cose.Sign(cose.Sign1, claim, "status-bucket", nil, key, nil)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := envelope.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	clearA := signed(refA, 0, now, now+1000, false)
	clearB := signed(refB, 0, now, now+1000, false)
	seeds := []AdmissionSnapshotBucket{{refA.URL, clearA}, {refB.URL, clearB}}
	source, err := NewHTTPSStatusSource(seeds, history, pool)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.CurrentObservation(floor, issuer, refA, point(now)); !errors.Is(err, ErrStatusHistoryMissing) {
		t.Fatalf("catalogue seed became active before a refresh: %v", err)
	}
	if _, err := NewHTTPSStatusSource(append(seeds, seeds[0]), history, pool); !errors.Is(err, ErrStatusSource) {
		t.Fatalf("duplicate catalogue URL: %v", err)
	}
	if _, err := NewHTTPSStatusSource([]AdmissionSnapshotBucket{{refB.URL, clearA}}, history, pool); err == nil {
		t.Fatal("accepted a seed signed for another URL")
	}

	sweep := func(a, b response, start, end roughtime.Interval, want StatusRefreshSummary) StatusHistoryFloor {
		t.Helper()
		mu.Lock()
		responses["/a"], responses["/b"] = a, b
		mu.Unlock()
		read := 0
		clock := func() (roughtime.Interval, error) {
			read++
			if read == 1 {
				return start, nil
			}
			return end, nil
		}
		next, got, err := source.Refresh(context.Background(), floor, clock)
		if err != nil || got != want || read != 2 {
			t.Fatalf("sweep = %+v, %v; clock reads %d", got, err, read)
		}
		return next
	}
	ok := func(wire []byte) response { return response{code: http.StatusOK, body: wire} }
	floor = sweep(ok(clearA), ok(clearB), point(now), point(now), StatusRefreshSummary{Observed: 2})
	before := floor
	revokedA := signed(refA, 1, now+100, now+1000, true)
	floor = sweep(ok(revokedA), response{code: http.StatusServiceUnavailable}, point(now+100), point(now+100),
		StatusRefreshSummary{Observed: 1, Unavailable: 1})
	if _, err := source.CurrentObservation(before, issuer, refB, point(now+100)); !errors.Is(err, ErrStatusHistoryContinuity) {
		t.Fatalf("old independently retained floor remained usable: %v", err)
	}

	check := func(ref StatusReference, generation uint64, wantRevoked bool) {
		t.Helper()
		observation, err := source.CurrentObservation(floor, issuer, ref, point(now+200))
		if err != nil || observation.claim.Generation != generation {
			t.Fatalf("observation of bucket %d: generation %d, %v", ref.Bucket, observation.claim.Generation, err)
		}
		if revoked, err := observation.Revoked(issuer, ref, now+200); err != nil || revoked != wantRevoked {
			t.Fatalf("revocation of bucket %d: %v, %v", ref.Bucket, revoked, err)
		}
	}
	check(refA, 1, true)
	check(refB, 0, false)

	before = floor
	floor = sweep(ok(clearB), response{code: http.StatusOK, body: make([]byte, maxStatusEnvelopeBytes+1), chunk: true},
		point(now+150), point(now+150), StatusRefreshSummary{Unavailable: 2})
	if floor != before {
		t.Fatal("invalid bucket responses changed the retained floor")
	}
	floor = sweep(ok(clearA), response{code: http.StatusFound}, point(now+175), point(now+175), StatusRefreshSummary{Unavailable: 2})
	if floor != before {
		t.Fatal("rollback or redirect changed the retained floor")
	}

	nextA := signed(refA, 2, now+200, now+1000, true)
	nextB := signed(refB, 1, now+200, now+2000, false)
	floor = sweep(ok(nextA), ok(nextB), point(now+200), roughtime.Interval{EarliestMS: now + 200, LatestMS: now + 1000},
		StatusRefreshSummary{Observed: 1, Unavailable: 1})
	check(refA, 1, true)
	check(refB, 1, false)
	if _, err := history.RetainedCeiling(floor, issuer, refA, now+1000); !errors.Is(err, ErrStatusKnownRevoked) {
		t.Fatalf("expiry erased retained revocation: %v", err)
	}
	if _, err := source.CurrentObservation(floor, issuer, StatusReference{URL: refB.URL, Bucket: 7}, point(now+200)); !errors.Is(err, ErrStatusReference) {
		t.Fatalf("admission accepted a different bucket identity: %v", err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := source.Refresh(cancelled, floor, func() (roughtime.Interval, error) {
		t.Error("cancelled refresh sampled the clock")
		return point(now + 200), nil
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled refresh: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if requests != 10 {
		t.Fatalf("refresh requests = %d, expected the ten configured pulls", requests)
	}
}

func TestHTTPSStatusCatalogueRejectsNoncanonicalURLs(t *testing.T) {
	for _, value := range []string{
		"http://127.0.0.1/bucket", "https://user@status.example/bucket",
		"https://status.example/bucket?private=value", "https://status.example/bucket#fragment",
		"https://STATUS.example/bucket", "https://status.example/a/../bucket",
		"https://status.example/a/%2e%2e/bucket", "https://status.example:443/bucket",
	} {
		if canonicalStatusURL(value) {
			t.Errorf("accepted %q", value)
		}
	}
	if !canonicalStatusURL("https://status.example/bucket") {
		t.Fatal("rejected a canonical HTTPS bucket")
	}
}
