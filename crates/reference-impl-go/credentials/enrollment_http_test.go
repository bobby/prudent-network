package credentials

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bobby/prudent-network/crates/reference-impl-go/roughtime"
	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
)

func fixtureEnrollmentRoutes(f enrollmentFixture) http.Handler {
	return EnrollmentRoutes(f.issuer, func() ([32]byte, [32]byte, error) {
		return repeatedBytes32(0x55), repeatedBytes32(0x66), nil
	}, func() (EnrollmentIssuance, error) {
		return f.material, nil
	})
}

func TestEnrollmentHTTP(t *testing.T) {
	f := enrollmentFixtureFor(t, 2)
	pin := "123456"
	code := f.offer(t, 0x42, &pin)
	handler := fixtureEnrollmentRoutes(f)
	request := func(path, mediaType, body string, auth []string, expectedStatus int, expectedError string) []byte {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", mediaType)
		for _, value := range auth {
			req.Header.Add("Authorization", value)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		if response.Code != expectedStatus || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: expected status %d and no-store, got %d", path, expectedStatus, response.Code)
		}
		if expectedError != "" {
			if strings.TrimSpace(response.Body.String()) != `{"error":"`+expectedError+`"}` {
				t.Fatalf("%s: expected error %s", path, expectedError)
			}
		}
		return response.Body.Bytes()
	}
	const formType = "application/x-www-form-urlencoded"
	form := url.Values{"grant_type": {enrollmentGrant}, "pre-authorized_code": {code}, "tx_code": {"000000"}}
	request("/token", formType, form.Encode(), nil, 400, "invalid_grant")
	request("/token", formType, form.Encode()+"&tx_code="+pin, nil, 400, "invalid_request")
	request("/token", formType, strings.Repeat("x", maxTokenFormBytes+1), nil, 413, "invalid_request")
	form.Set("tx_code", pin)

	f.clock.Store(enrollmentNow + 100)
	clearStatus := *f.status
	*f.status = func(string, StatusReference, uint64) (StatusObservation, error) {
		return StatusObservation{}, errors.New("synthetic private publisher diagnostic")
	}
	request("/token", formType, form.Encode(), nil, 503, "temporarily_unavailable")
	*f.status = clearStatus
	tokenJSON := request("/token", formType, form.Encode(), nil, 200, "")
	assertEnrollmentFixture(t, "token.json", tokenJSON)
	request("/token", formType, form.Encode(), nil, 400, "invalid_grant")
	var token EnrollmentToken
	if err := json.Unmarshal(tokenJSON, &token); err != nil {
		t.Fatal(err)
	}
	auth := []string{"Bearer " + token.AccessToken}
	credential := func(nonce string) string {
		t.Helper()
		proof := f.proof(t, nonce)
		b64 := base64.RawURLEncoding
		body, err := json.Marshal(map[string]any{
			"credential_configuration_id": proof.Configuration,
			"proof": map[string]string{
				"proof_type": proof.ProofType, "cose_sign1": b64.EncodeToString(proof.Proof),
			},
			"subject_keys": map[string]string{
				"ed25519": b64.EncodeToString(proof.Keys.Ed25519[:]), "mldsa": b64.EncodeToString(proof.Keys.MLDSA[:]),
				"x25519": b64.EncodeToString(proof.Keys.X25519[:]), "mlkem": b64.EncodeToString(proof.Keys.MLKEM[:]),
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	valid := credential(token.Nonce)
	f.clock.Store(enrollmentNow + 200)
	request("/credential", "application/json", valid, nil, 401, "invalid_token")
	request("/credential", "application/json", valid, []string{auth[0], auth[0]}, 401, "invalid_token")
	request("/credential", "text/plain", valid, auth, 415, "invalid_request")
	request("/credential", "application/json", valid+"{}", auth, 400, "invalid_request")
	request("/credential", "application/json", `{"credential_configuration_id":"ignored",`+valid[1:], auth, 400, "invalid_request")
	request("/credential", "application/json", strings.Repeat(" ", maxCredentialRequestBytes+1), auth, 413, "invalid_request")
	request("/credential", "application/json", credential("another challenge"), auth, 400, "invalid_proof")
	issued := request("/credential", "application/json", valid, auth, 200, "")
	var response struct {
		Format, Credential string
	}
	if err := json.Unmarshal(issued, &response); err != nil || response.Format != enrollmentCredentialType {
		t.Fatal("unexpected credential response")
	}
	wire, err := base64.RawURLEncoding.DecodeString(response.Credential)
	if err != nil {
		t.Fatal(err)
	}
	assertEnrollmentFixture(t, "logged-member.cbor", wire)
	request("/credential", "application/json", valid, auth, 401, "invalid_token")

	form.Set("pre-authorized_code", f.offer(t, 0x43, &pin))
	next := request("/token", formType, form.Encode(), nil, 200, "")
	if err := json.Unmarshal(next, &token); err != nil {
		t.Fatal(err)
	}
	*f.status = f.fixtureStatus(t, 2, enrollmentNow+1000, 0x04, false)
	request("/credential", "application/json", credential(token.Nonce),
		[]string{"Bearer " + token.AccessToken}, 400, "invalid_grant")
}

func TestRustWalletUsesGoEnrollmentHTTPS(t *testing.T) {
	if os.Getenv("PRUDENT_TEST_RUST_WALLET") != "1" {
		t.Skip("set PRUDENT_TEST_RUST_WALLET=1 to build and run the Rust wallet test")
	}
	f := enrollmentFixtureFor(t, 2)
	f.useInterval(t, func() (roughtime.Interval, error) {
		now := f.clock.Load()
		return roughtime.Interval{EarliestMS: now, LatestMS: now + 250}, nil
	})
	pin := "123456"
	code := f.offer(t, 0x42, &pin)
	var issued atomic.Uint64
	*f.log = func(id [32]byte, digest [64]byte, anchor transparency.Anchor, now uint64) (EnrollmentInclusion, error) {
		issued.Add(1)
		return singleEnrollmentLeaf(id, digest, anchor, now)
	}
	// Keep the two timestamps equal to those used by the approved Rust vector.
	routes := fixtureEnrollmentRoutes(f)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			f.clock.CompareAndSwap(enrollmentNow, enrollmentNow+100)
		case "/credential":
			f.clock.CompareAndSwap(enrollmentNow+100, enrollmentNow+200)
		}
		routes.ServeHTTP(w, r)
	}))
	f.issuer.authority.IssuerBase = "https://" + server.Listener.Addr().String() + "/"
	key := fixtureEnrollmentTLS(t, server.Listener.Addr().(*net.TCPAddr).IP)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{key}}
	server.StartTLS()
	t.Cleanup(server.Close)
	cert := filepath.Join(t.TempDir(), "issuer.der")
	if err := os.WriteFile(cert, server.Certificate().Raw, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "cargo", "test", "--locked", "-p", "prudent-admission",
		"--features", "issuer-http", "--test", "oid4vci_http", "wallet_redeems_go_https_fixture", "--", "--exact", "--ignored")
	cmd.Dir = "../../.."
	cmd.Env = append(os.Environ(), "PRUDENT_TEST_GO_ISSUER_URL="+server.URL,
		"PRUDENT_TEST_GO_ISSUER_TLS_DER="+cert, "PRUDENT_TEST_GO_ISSUER_OFFER="+code)
	if output, err := cmd.CombinedOutput(); err != nil || !bytes.Contains(output, []byte("1 passed")) {
		t.Fatalf("Rust wallet did not pass: %v\n%s", err, output)
	}
	// Close waits for all handlers before we examine the log count.
	server.Close()
	if count := issued.Load(); count != 1 {
		t.Fatalf("expected exactly one logged issuance, got %d", count)
	}
}

func fixtureEnrollmentTLS(t *testing.T, address net.IP) tls.Certificate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IPAddresses:           []net.IP{address},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	wire, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{wire}, PrivateKey: priv}
}
