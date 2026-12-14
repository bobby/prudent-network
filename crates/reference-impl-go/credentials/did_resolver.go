package credentials

import (
	"bytes"
	"container/list"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	didFetchTimeout    = 5 * time.Second
	defaultDIDCacheTTL = 24 * time.Hour
	maxDIDCacheTTL     = 30 * 24 * time.Hour
	maxDIDCacheEntries = 256
	maxBundleEndpoint  = 2_048
)

var (
	ErrDIDOrigin              = errors.New("invalid DID service origin")
	ErrDIDFetch               = errors.New("DID discovery fetch failed")
	ErrPublicationUnavailable = errors.New("publication is temporarily unavailable")
	ErrDIDResponseTooLarge    = errors.New("DID discovery response exceeds its size limit")
	ErrDIDBundleService       = errors.New("missing XSiteTrustBundle service")
	ErrDIDSiteUnconfigured    = errors.New("Site is not configured for trust bundle discovery")
)

type ResolvedDIDDocument struct {
	Document DIDDocument
	Body     []byte
}

type didCacheEntry struct {
	did       string
	fetchedAt time.Time
	resolved  ResolvedDIDDocument
}

// DIDResolver fetches bounded Site discovery documents directly over HTTPS.
// It caches only documents with the requested ID.
type DIDResolver struct {
	client http.Client
	ttl    time.Duration
	now    func() time.Time
	sites  map[string]struct{}

	mutex sync.Mutex
	lru   list.List
	cache map[string]*list.Element
}

// NewDIDResolver accepts the TLS roots for the Site endpoints. Nil uses the
// system roots. A zero TTL uses the nominal day-long document cache. Only
// explicitly provisioned Sites can supply a federation bundle.
func NewDIDResolver(roots *x509.CertPool, ttl time.Duration, permittedSites []string) (*DIDResolver, error) {
	if ttl < 0 || ttl > maxDIDCacheTTL || len(permittedSites) > maxMembershipRoots {
		return nil, ErrDIDDocument
	}
	if ttl == 0 {
		ttl = defaultDIDCacheTTL
	}
	sites := make(map[string]struct{}, len(permittedSites))
	for _, did := range permittedSites {
		if _, err := siteDIDURL(did); err != nil {
			return nil, err
		}
		sites[did] = struct{}{}
	}
	if roots != nil {
		roots = roots.Clone()
	}
	return &DIDResolver{
		client: http.Client{
			Timeout: didFetchTimeout,
			Transport: &http.Transport{
				TLSClientConfig:        &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
				DisableCompression:     true,
				IdleConnTimeout:        didFetchTimeout,
				MaxResponseHeaderBytes: maxDIDDocumentBytes,
			},
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
		},
		ttl: ttl, now: time.Now, sites: sites, cache: make(map[string]*list.Element),
	}, nil
}

func siteDIDURL(did string) (url.URL, error) {
	host, ok := strings.CutPrefix(did, "did:web:")
	if !ok || len(did) > maxDIDBytes {
		return url.URL{}, ErrDIDOrigin
	}
	labels := strings.Split(strings.TrimSuffix(host, "."), ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return url.URL{}, ErrDIDOrigin
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return url.URL{}, ErrDIDOrigin
			}
		}
	}
	// The Rust HTTPS URL parser canonicalizes IPv4-style hosts. Require
	// canonical dotted decimal when the last label triggers that parsing.
	last := strings.ToLower(labels[len(labels)-1])
	if strings.Trim(last, "0123456789") == "" ||
		strings.HasPrefix(last, "0x") && strings.Trim(last[2:], "0123456789abcdef") == "" {
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.Is4() || ip.String() != host {
			return url.URL{}, ErrDIDOrigin
		}
	}
	return url.URL{Scheme: "https", Host: strings.ToLower(host), Path: "/.well-known/did.json"}, nil
}

func (r *DIDResolver) Resolve(ctx context.Context, did string) (ResolvedDIDDocument, error) {
	origin, err := siteDIDURL(did)
	if err != nil {
		return ResolvedDIDDocument{}, err
	}
	return r.resolve(ctx, did, origin)
}

func (r *DIDResolver) resolve(ctx context.Context, did string, origin url.URL) (ResolvedDIDDocument, error) {
	if err := ctx.Err(); err != nil {
		return ResolvedDIDDocument{}, err
	}
	r.mutex.Lock()
	if item := r.cache[did]; item != nil {
		entry := item.Value.(didCacheEntry)
		age := r.now().Sub(entry.fetchedAt)
		if age >= 0 && age <= r.ttl {
			r.lru.MoveToFront(item)
			r.mutex.Unlock()
			entry.resolved.Body = bytes.Clone(entry.resolved.Body)
			return entry.resolved, nil
		}
		r.lru.Remove(item)
		delete(r.cache, did)
	}
	r.mutex.Unlock()

	body, err := r.get(ctx, origin, maxDIDDocumentBytes)
	if err != nil {
		return ResolvedDIDDocument{}, err
	}
	document, err := DecodeDIDDocument(body)
	if err != nil {
		return ResolvedDIDDocument{}, err
	}
	if document.ID != did {
		return ResolvedDIDDocument{}, ErrIssuer
	}
	resolved := ResolvedDIDDocument{document, body}
	r.mutex.Lock()
	if r.cache[did] == nil {
		if r.lru.Len() == maxDIDCacheEntries {
			last := r.lru.Back()
			delete(r.cache, last.Value.(didCacheEntry).did)
			r.lru.Remove(last)
		}
		snapshot := ResolvedDIDDocument{document, bytes.Clone(body)}
		r.cache[did] = r.lru.PushFront(didCacheEntry{did, r.now(), snapshot})
	}
	r.mutex.Unlock()
	return resolved, nil
}

// FetchTrustBundle pulls a current bundle from the Site's HTTPS origin.
// Apply the credential and federation verifiers to any candidate links.
func (r *DIDResolver) FetchTrustBundle(ctx context.Context, did string) (XSiteTrustBundle, error) {
	if _, configured := r.sites[did]; !configured {
		return XSiteTrustBundle{}, ErrDIDSiteUnconfigured
	}
	origin, err := siteDIDURL(did)
	if err != nil {
		return XSiteTrustBundle{}, err
	}
	resolved, err := r.resolve(ctx, did, origin)
	if err != nil {
		return XSiteTrustBundle{}, err
	}
	endpoint, ok := resolved.Document.ServiceEndpoint("XSiteTrustBundle")
	if !ok {
		return XSiteTrustBundle{}, ErrDIDBundleService
	}
	target, err := parseBundleEndpoint(origin, endpoint)
	if err != nil {
		return XSiteTrustBundle{}, err
	}
	wire, err := r.get(ctx, target, maxTrustBundleBytes)
	if err != nil {
		return XSiteTrustBundle{}, err
	}
	bundle, err := DecodeXSiteTrustBundle(wire)
	if err != nil {
		return XSiteTrustBundle{}, err
	}
	if bundle.Issuer != did {
		return XSiteTrustBundle{}, ErrIssuer
	}
	return bundle, nil
}

// ConfirmPublished compares exact carrier bytes against a live bundle.
func (r *DIDResolver) ConfirmPublished(ctx context.Context, did string, carrier []byte) (bool, error) {
	if len(carrier) == 0 || len(carrier) > maxBundleTCBytes {
		return false, nil
	}
	bundle, err := r.FetchTrustBundle(ctx, did)
	if err != nil {
		return false, err
	}
	for _, published := range bundle.TCs {
		if bytes.Equal(carrier, published) {
			return true, nil
		}
	}
	return false, nil
}

func parseBundleEndpoint(origin url.URL, endpoint string) (url.URL, error) {
	authority, ok := strings.CutPrefix(endpoint, "https://")
	if !ok || len(endpoint) > maxBundleEndpoint ||
		strings.ContainsAny(endpoint, "\\#") ||
		strings.IndexFunc(endpoint, func(c rune) bool { return c <= ' ' || c == 0x7f }) != -1 {
		return url.URL{}, ErrDIDOrigin
	}
	if end := strings.IndexAny(authority, "/?"); end >= 0 {
		authority = authority[:end]
	}
	if !strings.EqualFold(strings.TrimSuffix(authority, ":443"), origin.Host) {
		return url.URL{}, ErrDIDOrigin
	}
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return url.URL{}, ErrDIDOrigin
	}
	parsed.Host = origin.Host
	return *parsed, nil
}

func (r *DIDResolver) get(ctx context.Context, target url.URL, limit int) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, ErrDIDFetch
	}
	request.Header.Set("Accept-Encoding", "identity")
	response, err := r.client.Do(request)
	if err != nil {
		return nil, didTransferError(err)
	}
	defer response.Body.Close()
	if response.StatusCode >= 502 && response.StatusCode <= 504 {
		return nil, ErrPublicationUnavailable
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("%w: HTTP status %d", ErrDIDFetch, response.StatusCode)
	}
	if response.ContentLength > int64(limit) {
		return nil, ErrDIDResponseTooLarge
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if err != nil {
		return nil, didTransferError(err)
	}
	if len(body) > limit {
		return nil, ErrDIDResponseTooLarge
	}
	return body, nil
}

func didTransferError(err error) error {
	var network net.Error
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH) || (errors.As(err, &network) && network.Timeout()) {
		return ErrPublicationUnavailable
	}
	var target *url.Error
	if errors.As(err, &target) {
		err = target.Err
	}
	return fmt.Errorf("%w: %w", ErrDIDFetch, err)
}
