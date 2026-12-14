//go:build linux || darwin

package credentials

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/internal/protectedfile"
	"github.com/bobby/prudent-network/crates/reference-impl-go/roughtime"
)

const maxConcurrentStatusFetches = 16

var ErrStatusSource = errors.New("invalid or unavailable HTTPS status source")

type httpsStatusEntry struct {
	issuer    string
	reference StatusReference
	key       [32]byte
}

type StatusRefreshSummary struct {
	Observed, Unavailable int
}

// HTTPSStatusSource refreshes the fixed, operator-provisioned bucket
// catalogue. Credential presentations cannot add network destinations.
type HTTPSStatusSource struct {
	catalogue []httpsStatusEntry
	history   *StatusHistory
	client    *http.Client
	sweep     chan struct{}
}

// NewHTTPSStatusSource authenticates the seed identities without recording
// their observations. Nil roots uses the system TLS trust store.
func NewHTTPSStatusSource(seeds []AdmissionSnapshotBucket, history *StatusHistory, roots *x509.CertPool) (*HTTPSStatusSource, error) {
	if history == nil || len(seeds) == 0 || len(seeds) > maxAdmissionSnapshotItems {
		return nil, ErrStatusSource
	}
	seen := make(map[string]struct{}, len(seeds))
	catalogue := make([]httpsStatusEntry, 0, len(seeds))
	for _, seed := range seeds {
		if !canonicalStatusURL(seed.URL) {
			return nil, ErrStatusSource
		}
		if _, duplicate := seen[seed.URL]; duplicate {
			return nil, ErrStatusSource
		}
		seen[seed.URL] = struct{}{}
		envelope, err := cose.Decode(seed.Envelope, cose.Sign1, maxStatusEnvelopeBytes)
		if err != nil {
			return nil, err
		}
		claim, err := DecodeStatusBucketClaim(envelope.Payload)
		if err != nil {
			return nil, err
		}
		key, ok := history.pins[claim.Issuer]
		if !ok {
			return nil, ErrStatusReference
		}
		ref := StatusReference{URL: seed.URL, Bucket: claim.Bucket}
		if _, err := VerifyStatusBucket(seed.Envelope, claim.Issuer, ref, key, claim.IssuedAtMS, nil); err != nil {
			return nil, err
		}
		catalogue = append(catalogue, httpsStatusEntry{claim.Issuer, ref, key})
	}

	if roots != nil {
		roots = roots.Clone()
	}
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext:            dialer.DialContext,
			TLSClientConfig:        &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			DisableCompression:     true,
			IdleConnTimeout:        30 * time.Second,
			MaxIdleConns:           maxConcurrentStatusFetches,
			MaxResponseHeaderBytes: maxStatusEnvelopeBytes,
		},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &HTTPSStatusSource{
		catalogue: catalogue, history: history, client: client, sweep: make(chan struct{}, 1),
	}, nil
}

func canonicalStatusURL(value string) bool {
	if len(value) > maxSnapshotBucketURLBytes || strings.ContainsAny(value, "\\?#") ||
		strings.IndexFunc(value, func(c rune) bool { return c <= ' ' || c == 0x7f }) >= 0 {
		return false
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil ||
		parsed.Port() == "443" || parsed.Path == "" || parsed.String() != value {
		return false
	}
	if parsed.Host != strings.ToLower(parsed.Host) || strings.HasSuffix(parsed.Host, ":") {
		return false
	}
	if port := parsed.Port(); port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil || strconv.FormatUint(number, 10) != port {
			return false
		}
	}
	for _, segment := range strings.Split(parsed.EscapedPath(), "/") {
		decoded, err := url.PathUnescape(segment)
		if err != nil || decoded == "." || decoded == ".." {
			return false
		}
	}
	return true
}

// CurrentObservation reads the retained bucket selected by the configured
// issuer, URL and bucket number. It performs no network requests.
func (s *HTTPSStatusSource) CurrentObservation(expected StatusHistoryFloor, issuer string,
	ref StatusReference, now roughtime.Interval) (StatusObservation, error) {
	for _, entry := range s.catalogue {
		if entry.issuer == issuer && entry.reference.URL == ref.URL && entry.reference.Bucket == ref.Bucket {
			return s.history.CurrentObservationAtInterval(expected, issuer, ref, now)
		}
	}
	return StatusObservation{}, ErrStatusReference
}

// Refresh commits the accepted subset in one protected history replacement.
// The caller retains the returned floor independently before using it.
// A transport or publisher error affects only its configured bucket. An
// unsuccessful local commit returns no usable floor.
func (s *HTTPSStatusSource) Refresh(ctx context.Context, expected StatusHistoryFloor,
	clock func() (roughtime.Interval, error)) (StatusHistoryFloor, StatusRefreshSummary, error) {
	if clock == nil {
		return StatusHistoryFloor{}, StatusRefreshSummary{}, ErrTime
	}
	if err := ctx.Err(); err != nil {
		return StatusHistoryFloor{}, StatusRefreshSummary{}, err
	}
	select {
	case s.sweep <- struct{}{}:
		defer func() { <-s.sweep }()
	case <-ctx.Done():
		return StatusHistoryFloor{}, StatusRefreshSummary{}, ctx.Err()
	}
	started, err := clock()
	if err != nil {
		return StatusHistoryFloor{}, StatusRefreshSummary{}, err
	}
	if started.EarliestMS > started.LatestMS || started.EarliestMS < expected.TimeFloorMS {
		return StatusHistoryFloor{}, StatusRefreshSummary{}, ErrTime
	}

	bodies := make([][]byte, len(s.catalogue))
	jobs := make(chan int, len(s.catalogue))
	for i := range s.catalogue {
		jobs <- i
	}
	close(jobs)
	var workers sync.WaitGroup
	for range min(len(s.catalogue), maxConcurrentStatusFetches) {
		workers.Go(func() {
			for i := range jobs {
				bodies[i] = s.fetch(ctx, s.catalogue[i].reference.URL)
			}
		})
	}
	workers.Wait()

	var summary StatusRefreshSummary
	var floor StatusHistoryFloor
	err = s.history.file.WithLock(true, func(record *protectedfile.Record) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		state, err := readStatusHistory(record, expected)
		if err != nil {
			return err
		}
		observed, err := clock()
		if err != nil {
			return err
		}
		if observed.EarliestMS < started.EarliestMS || observed.EarliestMS > observed.LatestMS {
			return ErrTime
		}
		for i, entry := range s.catalogue {
			wire := bodies[i]
			if wire == nil || s.history.applyObservation(&state, wire, entry.issuer, entry.reference, entry.key, observed) != nil {
				summary.Unavailable++
				continue
			}
			summary.Observed++
		}
		if summary.Observed == 0 {
			floor = expected
			return nil
		}
		wire, err := state.encode()
		if err != nil {
			return err
		}
		if err := record.Write(wire); err != nil {
			return err
		}
		floor = state.floor(wire)
		return nil
	})
	if err != nil {
		return StatusHistoryFloor{}, StatusRefreshSummary{}, err
	}
	return floor, summary, nil
}

func (s *HTTPSStatusSource) fetch(ctx context.Context, endpoint string) []byte {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil
	}
	request.Header.Set("Accept-Encoding", "identity")
	response, err := s.client.Do(request)
	if err != nil {
		return nil
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.ContentLength > maxStatusEnvelopeBytes {
		return nil
	}
	wire, err := io.ReadAll(io.LimitReader(response.Body, maxStatusEnvelopeBytes+1))
	if err != nil || len(wire) > maxStatusEnvelopeBytes {
		return nil
	}
	return wire
}
