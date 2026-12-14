package credentials

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/roughtime"
)

var regenerateDeviceAddition = flag.Bool("regenerate-device-addition", false, "write the signed device addition fixture")

func TestDeviceAdditionApproval(t *testing.T) {
	const fixture = "../../../spec/vectors/device-addition/approval.cbor"
	const now = uint64(1_700_000_000_000)
	audience := repeatedBytes32(0x21)
	ed, ml, keys := fixtureKeys(t, 0x71)
	claim := DeviceAddition{
		Member: repeatedBytes32(0x31), Device: repeatedBytes32(0x32),
		Status:   StatusReference{URL: "https://site.example/status/0.cbor", Bucket: 0, Index: 5},
		IssuedAt: now, ValidUntil: now + 600_000,
	}
	signed, err := cose.Sign(cose.Hybrid44, claim.encode(), deviceAdditionPurpose, audience[:], ed, ml)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := signed.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if *regenerateDeviceAddition {
		if err := os.WriteFile(fixture, wire, 0644); err != nil {
			t.Fatal(err)
		}
	}
	locked, err := os.ReadFile(fixture)
	if err != nil || !bytes.Equal(wire, locked) {
		t.Fatalf("independent approval differs from the fixture: %v", err)
	}
	point := roughtime.Interval{EarliestMS: now, LatestMS: now}
	actual, err := VerifyDeviceAddition(locked, audience, keys, point)
	if err != nil || actual != claim {
		t.Fatalf("verify approval: %v", err)
	}
	foreign := audience
	foreign[31] ^= 1
	if _, err := VerifyDeviceAddition(locked, foreign, keys, point); err == nil {
		t.Fatal("accepted a different audience with the same device signing keys")
	}
	point.LatestMS = claim.ValidUntil
	if _, err := VerifyDeviceAddition(locked, audience, keys, point); !errors.Is(err, ErrTime) {
		t.Fatalf("accepted time crossing expiry: %v", err)
	}
}
