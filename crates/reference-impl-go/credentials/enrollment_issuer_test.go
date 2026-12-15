package credentials

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/roughtime"
	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
)

const (
	enrollmentNow  = uint64(1_700_500_000_000)
	enrollmentSite = "did:web:test-issuer.example"
)

func fixtureEnrollmentAuthority() EnrollmentAuthority {
	return EnrollmentAuthority{Site: enrollmentSite, IssuerBase: "https://test-issuer.example/", Audience: repeatedBytes32(0x21)}
}

type enrollmentFixture struct {
	issuer   *EnrollmentIssuer
	approval EnrollmentApproval
	material EnrollmentIssuance
	device   KeySet
	signer   ed25519.PrivateKey
	clock    *atomic.Uint64
	log      *EnrollmentLog
	status   *EnrollmentStatus
}

func enrollmentFixtureFor(t *testing.T, capacity int) enrollmentFixture {
	t.Helper()
	siteEd, siteML, site := fixtureKeys(t, 0x10)
	deviceEd, _, device := fixtureKeys(t, 0x20)
	clock := new(atomic.Uint64)
	clock.Store(enrollmentNow)
	submit := EnrollmentLog(singleEnrollmentLeaf)
	approval := EnrollmentApproval{Thumbprint: device.Thumbprint(), Capabilities: []string{"mesh.peer", "audit.read"},
		Status:    StatusReference{URL: "https://test-issuer.example/status/0.cbor", Index: 5},
		ValidFrom: 1_700_000_000_000, ValidUntil: 1_800_000_000_000}
	wire := signedEnrollmentStatus(t, siteEd, enrollmentSite, approval.Status, 1, enrollmentNow+3_600_000, 0, false)
	status := EnrollmentStatus(func(issuer string, ref StatusReference, now uint64) (StatusObservation, error) {
		return VerifyStatusBucket(wire, issuer, ref, site.Ed25519, now, nil)
	})
	s, err := NewEnrollmentIssuer(fixtureEnrollmentAuthority(), site, repeatedBytes32(0xab), capacity,
		func() (uint64, error) { return clock.Load(), nil },
		func(issuer string, ref StatusReference, now uint64) (StatusObservation, error) {
			return status(issuer, ref, now)
		},
		func(id [32]byte, digest [64]byte, anchor transparency.Anchor, now uint64) (EnrollmentInclusion, error) {
			return submit(id, digest, anchor, now)
		})
	if err != nil {
		t.Fatal(err)
	}
	return enrollmentFixture{
		issuer:   s,
		approval: approval,
		material: EnrollmentIssuance{ID: [16]byte(bytes.Repeat([]byte{0xaa}, 16)),
			Opening: repeatedBytes32(0x31), AnchorSeed: repeatedBytes32(0x32),
			Ed25519: siteEd, MLDSA: siteML},
		device: device, signer: deviceEd, clock: clock, log: &submit, status: &status,
	}
}

func signedEnrollmentStatus(t *testing.T, signer ed25519.PrivateKey, issuer string,
	ref StatusReference, generation, expires uint64, bits byte, frozen bool) []byte {
	t.Helper()
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write([]byte{bits}); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	bucket := StatusBucketClaim{Issuer: issuer, URL: ref.URL, Bucket: ref.Bucket, Size: 8, Frozen: frozen,
		IssuedAtMS: enrollmentNow - 1, ValidUntilMS: expires, Generation: generation, Compressed: compressed.Bytes()}
	payload, err := bucket.Encode()
	if err != nil {
		t.Fatal(err)
	}
	signed, err := cose.Sign(cose.Sign1, payload, "status-bucket", nil, signer, nil)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := signed.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func (f enrollmentFixture) fixtureStatus(t *testing.T, generation, expires uint64, bits byte, frozen bool) EnrollmentStatus {
	t.Helper()
	wire := signedEnrollmentStatus(t, f.material.Ed25519, enrollmentSite, f.approval.Status, generation, expires, bits, frozen)
	key := [32]byte(f.material.Ed25519.Public().(ed25519.PublicKey))
	return func(issuer string, ref StatusReference, now uint64) (StatusObservation, error) {
		return VerifyStatusBucket(wire, issuer, ref, key, now, nil)
	}
}

func (f enrollmentFixture) offer(t *testing.T, seed byte, pin *string) string {
	t.Helper()
	code, err := f.issuer.Offer(repeatedBytes32(seed), f.approval, pin)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func (f enrollmentFixture) exchange(t *testing.T, code string, pin *string) EnrollmentToken {
	t.Helper()
	token, err := f.issuer.Exchange(enrollmentGrant, code, pin, repeatedBytes32(0x55), repeatedBytes32(0x66))
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func (f enrollmentFixture) proof(t *testing.T, nonce string) EnrollmentRequest {
	t.Helper()
	payload, err := enrollmentProofPayload(nonce, enrollmentSite)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := deploymentEnrollmentProofBinding(f.issuer.authority.IssuerBase, f.issuer.authority.Audience, f.device.Thumbprint())
	if err != nil {
		t.Fatal(err)
	}
	signed, err := cose.Sign(cose.Sign1, payload, enrollmentProofPurpose, binding[:], f.signer, nil)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := signed.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return EnrollmentRequest{Configuration: enrollmentConfig, ProofType: enrollmentProofType,
		Keys: f.device, Proof: wire}
}

func singleEnrollmentLeaf(logID [32]byte, digest [64]byte, anchor transparency.Anchor, _ uint64) (EnrollmentInclusion, error) {
	entry, err := anchor.Entry(digest)
	if err != nil {
		return EnrollmentInclusion{}, err
	}
	return EnrollmentInclusion{LogID: logID, Size: 1, Root: transparency.Leaf(entry)}, nil
}

func assertEnrollmentFixture(t *testing.T, name string, got []byte) {
	t.Helper()
	want, err := os.ReadFile(filepath.Join("../../../spec/vectors/oid4vci-enrollment", name))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs from the Rust issuer fixture (%d versus %d bytes)", name, len(got), len(want))
	}
}

func TestEnrollmentIssuerReproducesRust(t *testing.T) {
	f := enrollmentFixtureFor(t, 2)
	code := f.offer(t, 0x42, nil)
	f.clock.Store(enrollmentNow + 100)
	token := f.exchange(t, code, nil)
	tokenJSON, err := json.Marshal(token)
	if err != nil {
		t.Fatal(err)
	}
	assertEnrollmentFixture(t, "token.json", tokenJSON)
	f.clock.Store(enrollmentNow + 200)
	valid := f.proof(t, token.Nonce)
	payload, err := enrollmentProofPayload(token.Nonce, enrollmentSite)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := deploymentEnrollmentProofBinding(f.issuer.authority.IssuerBase, repeatedBytes32(0x22), f.device.Thumbprint())
	if err != nil {
		t.Fatal(err)
	}
	for _, binding := range [][]byte{nil, foreign[:]} {
		signed, err := cose.Sign(cose.Sign1, payload, enrollmentProofPurpose, binding, f.signer, nil)
		if err != nil {
			t.Fatal(err)
		}
		bad := valid
		bad.Proof, err = signed.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.issuer.Redeem(token.AccessToken, bad, f.material); !errors.Is(err, errEnrollmentProof) {
			t.Fatalf("accepted proof outside the deployment profile: %v", err)
		}
	}
	wire, err := f.issuer.Redeem(token.AccessToken, valid, f.material)
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("PRUDENT_REGENERATE_OID4VCI_ENROLLMENT") == "1" {
		path := filepath.Join("../../../spec/vectors/oid4vci-enrollment", "logged-member.cbor")
		if err := os.WriteFile(path, wire, 0644); err != nil {
			t.Fatal(err)
		}
	}
	assertEnrollmentFixture(t, "logged-member.cbor", wire)
}

func TestEnrollmentValidationMakesSingleUseRetrySafe(t *testing.T) {
	f := enrollmentFixtureFor(t, 1)
	pin, wrongPIN := "123456", "234567"
	code := f.offer(t, 0x42, &pin)
	tokenSeed, nonce := repeatedBytes32(0x55), repeatedBytes32(0x66)
	for _, wrong := range []*string{nil, &wrongPIN} {
		if _, err := f.issuer.Exchange(enrollmentGrant, code, wrong, tokenSeed, nonce); !errors.Is(err, ErrEnrollmentPIN) {
			t.Fatalf("rejected PIN: %v", err)
		}
	}
	token := f.exchange(t, code, &pin)
	if _, err := f.issuer.Exchange(enrollmentGrant, code, &pin, tokenSeed, nonce); !errors.Is(err, ErrEnrollmentOffer) {
		t.Fatalf("reused offer: %v", err)
	}
	second := f.offer(t, 0x43, nil)
	if _, err := f.issuer.Exchange(enrollmentGrant, second, nil, tokenSeed, nonce); !errors.Is(err, ErrEnrollmentCollision) {
		t.Fatalf("token collision: %v", err)
	}
	if _, err := f.issuer.Exchange(enrollmentGrant, second, nil, repeatedBytes32(0x56), nonce); !errors.Is(err, ErrEnrollmentCapacity) {
		t.Fatalf("full token store: %v", err)
	}
	request := f.proof(t, token.Nonce)
	other := request
	other.Keys.X25519[0] ^= 1
	if _, err := f.issuer.Redeem(token.AccessToken, other, f.material); !errors.Is(err, ErrThumbprint) {
		t.Fatalf("substituted four-key device: %v", err)
	}
	other = f.proof(t, "wrong challenge")
	if _, err := f.issuer.Redeem(token.AccessToken, other, f.material); err == nil {
		t.Fatal("accepted proof for another challenge")
	}

	var firstDigest [64]byte
	var firstAnchor transparency.Anchor
	logUnavailable := errors.New("synthetic log unavailable")
	*f.log = func(_ [32]byte, digest [64]byte, anchor transparency.Anchor, _ uint64) (EnrollmentInclusion, error) {
		firstDigest, firstAnchor = digest, anchor
		return EnrollmentInclusion{}, logUnavailable
	}
	if _, err := f.issuer.Redeem(token.AccessToken, request, f.material); !errors.Is(err, logUnavailable) {
		t.Fatalf("failed log submission: %v", err)
	}
	changed := f.material
	changed.ID[0]++
	changed.Opening[0]++
	changed.AnchorSeed[0]++
	*f.log = func(logID [32]byte, digest [64]byte, anchor transparency.Anchor, now uint64) (EnrollmentInclusion, error) {
		if digest != firstDigest || anchor != firstAnchor {
			t.Fatal("retry changed the prepared log request")
		}
		proof, err := singleEnrollmentLeaf(logID, digest, anchor, now)
		proof.Root[0] ^= 1
		return proof, err
	}
	if _, err := f.issuer.Redeem(token.AccessToken, request, changed); !errors.Is(err, ErrCredentialReceipt) {
		t.Fatalf("wrong log receipt: %v", err)
	}
	*f.log = singleEnrollmentLeaf
	wire, err := f.issuer.Redeem(token.AccessToken, request, changed)
	if err != nil {
		t.Fatal(err)
	}
	assertEnrollmentFixture(t, "logged-member.cbor", wire)
	if _, err := f.issuer.Redeem(token.AccessToken, request, f.material); !errors.Is(err, ErrEnrollmentToken) {
		t.Fatalf("reused token: %v", err)
	}
	f.exchange(t, second, nil)
}

func TestEnrollmentDeadlinesAndClockRegression(t *testing.T) {
	t.Run("exact offer expiry", func(t *testing.T) {
		f := enrollmentFixtureFor(t, 1)
		code := f.offer(t, 0x42, nil)
		f.clock.Store(enrollmentNow + enrollmentOfferTTL)
		if _, err := f.issuer.Exchange(enrollmentGrant, code, nil, repeatedBytes32(0x55), repeatedBytes32(0x66)); !errors.Is(err, ErrEnrollmentOffer) {
			t.Fatalf("exchange at offer expiry: %v", err)
		}
	})
	for _, check := range []struct {
		name          string
		approvedUntil uint64
		completed     uint64
		want          error
	}{
		{"token expiry after log append", enrollmentNow + enrollmentOfferTTL, enrollmentNow + enrollmentTokenTTL, ErrEnrollmentToken},
		{"approval expiry after log append", enrollmentNow + 15_000, enrollmentNow + 15_000, ErrEnrollmentToken},
		{"clock regression after log append", enrollmentNow + enrollmentOfferTTL, enrollmentNow - 1, ErrEnrollmentClock},
	} {
		t.Run(check.name, func(t *testing.T) {
			f := enrollmentFixtureFor(t, 1)
			f.approval.ValidUntil = check.approvedUntil
			code := f.offer(t, 0x42, nil)
			token := f.exchange(t, code, nil)
			lifetime := min(enrollmentTokenTTL, check.approvedUntil-enrollmentNow) / 1000
			if token.ExpiresIn != lifetime || token.NonceExpiresIn != lifetime {
				t.Fatal("token exceeded its approval")
			}
			*f.log = func(logID [32]byte, digest [64]byte, anchor transparency.Anchor, now uint64) (EnrollmentInclusion, error) {
				f.clock.Store(check.completed)
				return singleEnrollmentLeaf(logID, digest, anchor, now)
			}
			result, err := f.issuer.Redeem(token.AccessToken, f.proof(t, token.Nonce), f.material)
			if result != nil || !errors.Is(err, check.want) {
				t.Fatalf("credential release across a time boundary: %v", err)
			}
		})
	}
}

func TestEnrollmentConcurrentRedemptionConsumesOnce(t *testing.T) {
	f := enrollmentFixtureFor(t, 1)
	token := f.exchange(t, f.offer(t, 0x42, nil), nil)
	req := f.proof(t, token.Nonce)
	var calls atomic.Uint32
	*f.log = func(logID [32]byte, digest [64]byte, anchor transparency.Anchor, now uint64) (EnrollmentInclusion, error) {
		calls.Add(1)
		return singleEnrollmentLeaf(logID, digest, anchor, now)
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for range 2 {
		wg.Go(func() {
			_, err := f.issuer.Redeem(token.AccessToken, req, f.material)
			results <- err
		})
	}
	wg.Wait()
	close(results)
	success := 0
	for err := range results {
		if err == nil {
			success++
		} else if !errors.Is(err, ErrEnrollmentToken) {
			t.Fatal(err)
		}
	}
	if success != 1 || calls.Load() != 1 {
		t.Fatalf("got %d successful releases and %d log submissions", success, calls.Load())
	}
}

func TestEnrollmentStatusRejectsInvalidOfferWithoutConsumingCode(t *testing.T) {
	f := enrollmentFixtureFor(t, 1)
	clearStatus := *f.status
	codeSeed := repeatedBytes32(0x42)
	unavailable := func(string, StatusReference, uint64) (StatusObservation, error) {
		return StatusObservation{}, errors.New("test publication unavailable")
	}
	wrongKey, _, site := fixtureKeys(t, 0x55)
	foreignPin := signedEnrollmentStatus(t, wrongKey, enrollmentSite, f.approval.Status, 1, enrollmentNow+2000, 0, false)
	wrongIssuer := "did:web:another-site.example"
	foreignIssuer := signedEnrollmentStatus(t, f.material.Ed25519, wrongIssuer, f.approval.Status, 1, enrollmentNow+2000, 0, false)
	for _, tc := range []struct {
		name   string
		source EnrollmentStatus
		want   error
	}{
		{"unavailable", unavailable, ErrEnrollmentStatus},
		{"expired", f.fixtureStatus(t, 1, enrollmentNow, 0, false), ErrEnrollmentStatus},
		{"revoked", f.fixtureStatus(t, 1, enrollmentNow+2000, 0x04, false), ErrEnrollmentRevoked},
		{"frozen", f.fixtureStatus(t, 1, enrollmentNow+2000, 0, true), ErrEnrollmentFrozen},
		{"foreign-pin", func(issuer string, ref StatusReference, now uint64) (StatusObservation, error) {
			return VerifyStatusBucket(foreignPin, issuer, ref, site.Ed25519, now, nil)
		}, ErrEnrollmentStatus},
		{"foreign-issuer", func(_ string, ref StatusReference, now uint64) (StatusObservation, error) {
			return VerifyStatusBucket(foreignIssuer, wrongIssuer, ref,
				[32]byte(f.material.Ed25519.Public().(ed25519.PublicKey)), now, nil)
		}, ErrEnrollmentStatus},
	} {
		t.Run(tc.name, func(t *testing.T) {
			*f.status = tc.source
			if code, err := f.issuer.Offer(codeSeed, f.approval, nil); code != "" || !errors.Is(err, tc.want) {
				t.Fatalf("invalid status returned an offer or wrong error: %v", err)
			}
		})
	}
	*f.status = clearStatus
	code := f.offer(t, 0x42, nil)
	*f.status = unavailable
	result, err := f.issuer.Exchange(enrollmentGrant, code, nil, repeatedBytes32(0x55), repeatedBytes32(0x66))
	if result.AccessToken != "" || !errors.Is(err, ErrEnrollmentStatus) {
		t.Fatalf("unavailable status returned a token or wrong error: %v", err)
	}
	// A freeze prevents new allocations. An earlier allocation still uses its signed bit.
	*f.status = f.fixtureStatus(t, 2, enrollmentNow+2000, 0, true)
	f.exchange(t, code, nil)
}

func TestEnrollmentStatusRechecksAfterLoggingAndPreservesCommitment(t *testing.T) {
	for _, condition := range []string{"unavailable", "earlier deadline"} {
		t.Run(condition, func(t *testing.T) {
			f := enrollmentFixtureFor(t, 1)
			clearStatus := *f.status
			if condition == "earlier deadline" {
				*f.status = f.fixtureStatus(t, 1, enrollmentNow+100, 0, false)
				clearStatus = f.fixtureStatus(t, 2, enrollmentNow+1000, 0, false)
			}
			token := f.exchange(t, f.offer(t, 0x42, nil), nil)
			request := f.proof(t, token.Nonce)
			var digest [64]byte
			var anchor transparency.Anchor
			*f.log = func(logID [32]byte, candidate [64]byte, signed transparency.Anchor, now uint64) (EnrollmentInclusion, error) {
				digest, anchor = candidate, signed
				switch condition {
				case "unavailable":
					*f.status = func(string, StatusReference, uint64) (StatusObservation, error) {
						return StatusObservation{}, errors.New("test status lost during logging")
					}
				case "earlier deadline":
					f.clock.Store(enrollmentNow + 100)
					*f.status = clearStatus
				}
				return singleEnrollmentLeaf(logID, candidate, signed, now)
			}
			wire, err := f.issuer.Redeem(token.AccessToken, request, f.material)
			if wire != nil || !errors.Is(err, ErrEnrollmentStatus) {
				t.Fatalf("released credential across lost status: %v", err)
			}
			*f.status = clearStatus
			changed := f.material
			changed.ID[0]++
			changed.Opening[0]++
			changed.AnchorSeed[0]++
			*f.log = func(logID [32]byte, candidate [64]byte, signed transparency.Anchor, now uint64) (EnrollmentInclusion, error) {
				if candidate != digest || signed != anchor {
					t.Fatal("changed commitment on retry")
				}
				return singleEnrollmentLeaf(logID, candidate, signed, now)
			}
			wire, err = f.issuer.Redeem(token.AccessToken, request, changed)
			if err != nil {
				t.Fatal(err)
			}
			assertEnrollmentFixture(t, "logged-member.cbor", wire)
		})
	}
}

func (f *enrollmentFixture) useInterval(t *testing.T, clock func() (roughtime.Interval, error)) {
	t.Helper()
	prior := f.issuer
	var err error
	f.issuer, err = NewEnrollmentIssuerWithInterval(prior.authority, prior.keys, prior.logID, prior.capacity,
		clock, prior.status, prior.submit)
	if err != nil {
		t.Fatal(err)
	}
}

func TestEnrollmentIntervalRequiresBothApprovalBounds(t *testing.T) {
	for _, expiresDuringLog := range []bool{false, true} {
		name := "release inside interval"
		if expiresDuringLog {
			name = "approval expiry during log"
		}
		t.Run(name, func(t *testing.T) {
			f := enrollmentFixtureFor(t, 1)
			now := roughtime.Interval{EarliestMS: enrollmentNow, LatestMS: enrollmentNow + 2_000}
			f.useInterval(t, func() (roughtime.Interval, error) { return now, nil })
			f.approval.ValidFrom = enrollmentNow + 1_000
			f.approval.ValidUntil = enrollmentNow + 6_000

			token := f.exchange(t, f.offer(t, 0x42, nil), nil)
			if token.ExpiresIn != 4 || token.NonceExpiresIn != 4 {
				t.Fatalf("unexpected advertised lifetime: %d/%d", token.ExpiresIn, token.NonceExpiresIn)
			}
			request := f.proof(t, token.Nonce)
			logCalls := 0
			*f.log = func(id [32]byte, digest [64]byte, anchor transparency.Anchor, seconds uint64) (EnrollmentInclusion, error) {
				logCalls++
				if seconds != (enrollmentNow+1_000)/1_000 {
					t.Fatalf("log time used the wrong bound: %d", seconds)
				}
				if expiresDuringLog {
					now.LatestMS = f.approval.ValidUntil
				}
				return singleEnrollmentLeaf(id, digest, anchor, seconds)
			}
			if wire, err := f.issuer.Redeem(token.AccessToken, request, f.material); wire != nil || !errors.Is(err, ErrTime) || logCalls != 0 {
				t.Fatalf("released or logged before approval was current: %v (%d log calls)", err, logCalls)
			}

			now.EarliestMS = enrollmentNow - 1
			now.LatestMS = enrollmentNow + 3_000
			if wire, err := f.issuer.Redeem(token.AccessToken, request, f.material); wire != nil || !errors.Is(err, ErrEnrollmentClock) {
				t.Fatalf("accepted a regressed lower bound: %v", err)
			}
			now.EarliestMS = f.approval.ValidFrom
			now.LatestMS = enrollmentNow + 1_500
			if wire, err := f.issuer.Redeem(token.AccessToken, request, f.material); wire != nil || !errors.Is(err, ErrEnrollmentClock) {
				t.Fatalf("accepted a regressed upper bound: %v", err)
			}
			now.EarliestMS = enrollmentNow + 5_000
			now.LatestMS = enrollmentNow + 4_000
			if wire, err := f.issuer.Redeem(token.AccessToken, request, f.material); wire != nil || !errors.Is(err, ErrEnrollmentClock) {
				t.Fatalf("accepted an inverted interval: %v", err)
			}
			now.EarliestMS = f.approval.ValidFrom
			wire, err := f.issuer.Redeem(token.AccessToken, request, f.material)
			if expiresDuringLog {
				if wire != nil || !errors.Is(err, ErrEnrollmentToken) {
					t.Fatalf("released a credential at its exclusive upper deadline: %v", err)
				}
			} else if len(wire) == 0 || err != nil {
				t.Fatalf("issuance failed after the lower bound caught up: %v", err)
			}
			if logCalls != 1 {
				t.Fatalf("expected one log call, got %d", logCalls)
			}
		})
	}
}

func TestEnrollmentIntervalChecksStatusExpiryDuringLogging(t *testing.T) {
	f := enrollmentFixtureFor(t, 1)
	now := roughtime.Interval{EarliestMS: enrollmentNow, LatestMS: enrollmentNow + 2_000}
	f.useInterval(t, func() (roughtime.Interval, error) { return now, nil })

	*f.status = f.fixtureStatus(t, 1, now.LatestMS, 0, false)
	code := repeatedBytes32(0x42)
	if offer, err := f.issuer.Offer(code, f.approval, nil); offer != "" || !errors.Is(err, ErrEnrollmentStatus) {
		t.Fatalf("accepted status expiring at the latest bound: %v", err)
	}
	*f.status = f.fixtureStatus(t, 2, enrollmentNow+3_000, 0, false)
	token := f.exchange(t, f.offer(t, 0x42, nil), nil)
	if token.ExpiresIn != 298 || token.NonceExpiresIn != 298 {
		t.Fatalf("token TTL ignored the width of the interval: %d/%d", token.ExpiresIn, token.NonceExpiresIn)
	}
	request := f.proof(t, token.Nonce)
	var digest [64]byte
	var anchor transparency.Anchor
	*f.log = func(id [32]byte, candidate [64]byte, signed transparency.Anchor, seconds uint64) (EnrollmentInclusion, error) {
		digest, anchor = candidate, signed
		now.LatestMS = enrollmentNow + 3_000
		*f.status = f.fixtureStatus(t, 3, enrollmentNow+4_000, 0, false)
		return singleEnrollmentLeaf(id, candidate, signed, seconds)
	}
	if wire, err := f.issuer.Redeem(token.AccessToken, request, f.material); wire != nil || !errors.Is(err, ErrEnrollmentStatus) {
		t.Fatalf("refreshed status extended the in-flight deadline: %v", err)
	}

	changed := f.material
	changed.Opening[0]++
	*f.log = func(id [32]byte, candidate [64]byte, signed transparency.Anchor, seconds uint64) (EnrollmentInclusion, error) {
		if candidate != digest || signed != anchor {
			t.Fatal("commitment changed on retry")
		}
		return singleEnrollmentLeaf(id, candidate, signed, seconds)
	}
	wire, err := f.issuer.Redeem(token.AccessToken, request, changed)
	if err != nil {
		t.Fatal(err)
	}
	assertEnrollmentFixture(t, "logged-member.cbor", wire)
}
