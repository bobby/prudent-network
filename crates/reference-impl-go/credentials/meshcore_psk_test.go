package credentials

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"flag"
	"os"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/roughtime"
)

var regenerateMeshCorePsk = flag.Bool("regenerate-meshcore-psk", false, "write the signed MeshCore PSK witness")

func TestMeshCorePskEnvelope(t *testing.T) {
	const site = "did:web:site.example"
	const now = uint64(1_700_000_000_000)
	const path = "../../../spec/vectors/meshcore-psk/scoped.cbor"
	group := [16]byte(bytes.Repeat([]byte{0xBB}, 16))
	recipient := repeatedBytes32(0xAA)
	rotation := repeatedBytes32(0xCF)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x71}, ed25519.SeedSize))
	pin := [32]byte(key.Public().(ed25519.PublicKey))
	binding := meshCoreBinding(site, group, recipient, rotation)

	payload := appendHead(nil, 5, 11)
	payload = append(payload, 0x61, 'v', 2)
	payload = appendText(appendText(payload, "type"), "meshcore_psk_distribution")
	payload = appendBytes(appendText(payload, "group_id"), group[:])
	payload = appendText(appendText(payload, "site_did"), site)
	payload = appendBytes(appendText(payload, "aead_nonce"), bytes.Repeat([]byte{0xEE}, 12))
	payload = appendHead(appendText(payload, "valid_from"), 0, now)
	payload = appendBytes(appendText(payload, "rotation_id"), rotation[:])
	payload = appendHead(appendText(payload, "valid_until"), 0, now+maxMeshCoreValidityMS)
	payload = appendBytes(appendText(payload, "kem_ciphertext"), bytes.Repeat([]byte{0xCC}, 1088))
	payload = appendBytes(appendText(payload, "aead_ciphertext"), bytes.Repeat([]byte{0xDD}, 48))
	payload = appendBytes(appendText(payload, "recipient_thumbprint"), recipient[:])

	sign := func(body, scope []byte) []byte {
		t.Helper()
		env, err := cose.Sign(cose.Sign1, body, meshCorePurpose, scope, key, nil)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := env.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	wire := sign(payload, binding[:])
	if *regenerateMeshCorePsk {
		if err := os.WriteFile(path, wire, 0644); err != nil {
			t.Fatal(err)
		}
	}
	fixture, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(fixture, wire) {
		t.Fatal("Go did not reproduce the scoped PSK carrier")
	}

	point := roughtime.Interval{EarliestMS: now, LatestMS: now}
	claim, err := VerifyMeshCorePsk(fixture, site, pin, group, recipient, rotation, point)
	if err != nil {
		t.Fatal(err)
	}
	if claim.Group != group || claim.ValidFrom != now || claim.Rotation != rotation {
		t.Fatalf("unexpected claim: %v", err)
	}
	foreign := group
	foreign[15] ^= 1
	if _, err := VerifyMeshCorePsk(fixture, site, pin, foreign, recipient, rotation, point); err == nil {
		t.Fatal("accepted another group sharing the Site root")
	}
	stale := rotation
	stale[31] ^= 1
	if _, err := VerifyMeshCorePsk(fixture, site, pin, group, recipient, stale, point); err == nil {
		t.Fatal("accepted a previous rotation")
	}
	if _, err := VerifyMeshCorePsk(sign(payload, nil), site, pin, group, recipient, rotation, point); err == nil {
		t.Fatal("accepted an empty-binding envelope")
	}
	conflicting := bytes.Replace(payload, group[:], foreign[:], 1)
	if _, err := VerifyMeshCorePsk(sign(conflicting, binding[:]), site, pin, group, recipient, rotation, point); !errors.Is(err, ErrClaim) {
		t.Fatalf("accepted inconsistent group inside the signed body: %v", err)
	}
	window := roughtime.Interval{EarliestMS: now, LatestMS: now + maxMeshCoreValidityMS}
	if _, err := VerifyMeshCorePsk(fixture, site, pin, group, recipient, rotation, window); !errors.Is(err, ErrTime) {
		t.Fatalf("accepted interval crossing expiry: %v", err)
	}
}
