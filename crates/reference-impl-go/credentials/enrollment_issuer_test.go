package credentials

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
)

const (
	enrollmentNow  = uint64(1_700_500_000_000)
	enrollmentSite = "did:web:test-issuer.example"
)

type enrollmentFixture struct {
	issuer   *EnrollmentIssuer
	approval EnrollmentApproval
	material EnrollmentIssuance
	device   KeySet
	signer   ed25519.PrivateKey
	clock    *atomic.Uint64
	log      *EnrollmentLog
}

func enrollmentFixtureFor(t *testing.T, capacity int) enrollmentFixture {
	t.Helper()
	siteEd, siteML, site := fixtureKeys(t, 0x10)
	deviceEd, _, device := fixtureKeys(t, 0x20)
	clock := new(atomic.Uint64)
	clock.Store(enrollmentNow)
	submit := EnrollmentLog(singleEnrollmentLeaf)
	s, err := NewEnrollmentIssuer(enrollmentSite, site, repeatedBytes32(0xab), capacity,
		func() (uint64, error) { return clock.Load(), nil },
		func(id [32]byte, digest [64]byte, anchor transparency.Anchor, now uint64) (EnrollmentInclusion, error) {
			return submit(id, digest, anchor, now)
		})
	if err != nil {
		t.Fatal(err)
	}
	return enrollmentFixture{
		issuer: s,
		approval: EnrollmentApproval{Thumbprint: device.Thumbprint(), Capabilities: []string{"mesh.peer", "audit.read"},
			Status:    StatusReference{URL: "https://test-issuer.example/status/0.cbor", Index: 5},
			ValidFrom: 1_700_000_000_000, ValidUntil: 1_800_000_000_000},
		material: EnrollmentIssuance{ID: [16]byte(bytes.Repeat([]byte{0xaa}, 16)),
			Opening: repeatedBytes32(0x31), AnchorSeed: repeatedBytes32(0x32),
			Ed25519: siteEd, MLDSA: siteML},
		device: device, signer: deviceEd, clock: clock, log: &submit,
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
	signed, err := cose.Sign(cose.Sign1, payload, enrollmentProofPurpose, nil, f.signer, nil)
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
	wire, err := f.issuer.Redeem(token.AccessToken, f.proof(t, token.Nonce), f.material)
	if err != nil {
		t.Fatal(err)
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
