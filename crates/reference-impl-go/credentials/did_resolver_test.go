package credentials

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func TestDIDResolverPullsTheCurrentSiteBundle(t *testing.T) {
	const (
		did        = "did:web:site-a.example"
		host       = "site-a.example"
		didPath    = "/.well-known/did.json"
		bundlePath = "/trust.cbor"
	)
	read := func(path string) []byte {
		t.Helper()
		wire, err := os.ReadFile("../../../spec/vectors/" + path)
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	document := read("did-document-signature/did.json")
	published := read("x-site-trust-bundle/issued-link.cbor")
	empty := read("x-site-trust-bundle/empty.cbor")
	link := read("credentials/positive/x-site-tc-001.cbor")
	wrong, err := (XSiteTrustBundle{Issuer: "did:web:site-b.example"}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Replace(document, []byte("https://site-a.example"), []byte("https://site-b.example"), 1)
	responses := []struct {
		path     string
		body     []byte
		redirect bool
		chunked  bool
	}{
		{didPath, []byte(`{"id":"did:web:site-b.example"}`), false, false},
		{didPath, nil, true, false},
		{didPath, bytes.Repeat([]byte(" "), maxDIDDocumentBytes+1), false, true},
		{didPath, document, false, false},
		{bundlePath, wrong, false, false},
		{bundlePath, nil, true, false},
		{bundlePath, bytes.Repeat([]byte(" "), maxTrustBundleBytes+1), false, true},
		{bundlePath, published, false, false},
		{bundlePath, empty, false, false},
		{didPath, changed, false, false},
	}
	var requests atomic.Int32
	r := newLoopbackDIDResolver(t, []string{host}, http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		index := int(requests.Add(1) - 1)
		if index >= len(responses) || request.Host != host || request.URL.Path != responses[index].path {
			t.Errorf("unexpected request %d: %s %s", index, request.Host, request.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		response := responses[index]
		if response.redirect {
			http.Redirect(w, request, "/not-followed", http.StatusFound)
			return
		}
		if response.chunked {
			w.(http.Flusher).Flush()
		}
		_, _ = w.Write(response.body)
	}))
	now := time.Unix(100, 0)
	r.now = func() time.Time { return now }
	ctx := context.Background()
	if _, err := r.FetchTrustBundle(ctx, "did:web:site-b.example"); !errors.Is(err, ErrDIDSiteUnconfigured) {
		t.Fatalf("request for an unconfigured Site: %v", err)
	}

	for _, want := range []error{ErrIssuer, ErrDIDFetch, ErrDIDResponseTooLarge} {
		if _, err := r.Resolve(ctx, did); !errors.Is(err, want) || len(r.cache) != 0 {
			t.Fatalf("rejected discovery or cache entry: %v", err)
		}
	}
	resolved, err := r.Resolve(ctx, did)
	if err != nil || !bytes.Equal(resolved.Body, document) {
		t.Fatalf("verified Site body: %v", err)
	}
	resolved.Body[0] ^= 1
	cached, err := r.Resolve(ctx, did)
	if err != nil || !bytes.Equal(cached.Body, document) {
		t.Fatalf("caller changed cached bytes: %v", err)
	}
	for _, want := range []error{ErrIssuer, ErrDIDFetch, ErrDIDResponseTooLarge} {
		if _, err := r.FetchTrustBundle(ctx, did); !errors.Is(err, want) {
			t.Fatalf("rejected publication: %v, expected %v", err, want)
		}
	}
	now = now.Add(time.Minute)
	for _, want := range []bool{true, false} {
		if ok, err := r.ConfirmPublished(ctx, did, link); err != nil || ok != want {
			t.Fatalf("publication match = %v, %v; expected %v", ok, err, want)
		}
	}
	now = now.Add(time.Millisecond)
	if _, err := r.FetchTrustBundle(ctx, did); !errors.Is(err, ErrDIDOrigin) {
		t.Fatalf("expired cache did not refresh or cross-Site endpoint was accepted: %v", err)
	}
	if got := requests.Load(); got != int32(len(responses)) {
		t.Fatalf("received %d requests, expected %d", got, len(responses))
	}
}

func TestDIDOriginAndTrustBundleEndpoint(t *testing.T) {
	origin, err := siteDIDURL("did:web:site-a.example")
	if err != nil || origin.String() != "https://site-a.example/.well-known/did.json" {
		t.Fatalf("Site origin = %v, %v", origin, err)
	}
	for _, did := range []string{
		"did:web:", "did:key:site-a.example", "did:web:site-a.example/path",
		"did:web:site-a.example%3A8443", "did:web:127.1", "did:web:0x7f.0.0.1", "did:web:site..example",
	} {
		if _, err := siteDIDURL(did); !errors.Is(err, ErrDIDOrigin) {
			t.Errorf("%q: %v", did, err)
		}
	}
	if _, err := parseBundleEndpoint(origin, "https://SITE-A.example:443/bundle"); err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range []string{
		"http://site-a.example/bundle", "https://site-b.example/bundle", "https://site-a.example:444/bundle",
		"https://site-a.example@site-a.example/bundle", "https://site-a.example/bundle#", "https://site-a.example/\\bundle",
	} {
		if _, err := parseBundleEndpoint(origin, endpoint); !errors.Is(err, ErrDIDOrigin) {
			t.Errorf("%q: %v", endpoint, err)
		}
	}
}

func newLoopbackDIDResolver(t *testing.T, hosts []string, handler http.Handler) *DIDResolver {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: hosts,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}}}
	server.StartTLS()
	t.Cleanup(server.Close)
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	dids := make([]string, 0, len(hosts))
	for _, host := range hosts {
		dids = append(dids, "did:web:"+host)
	}
	r, err := NewDIDResolver(pool, time.Minute, dids)
	if err != nil {
		t.Fatal(err)
	}
	dialer := &net.Dialer{}
	transport := r.client.Transport.(*http.Transport)
	t.Cleanup(transport.CloseIdleConnections)
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil || port != "443" || !slices.Contains(hosts, host) {
			return nil, fmt.Errorf("unexpected dial address %s", address)
		}
		return dialer.DialContext(ctx, network, server.Listener.Addr().String())
	}
	return r
}
