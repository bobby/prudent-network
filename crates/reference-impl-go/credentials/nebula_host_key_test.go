package credentials

import (
	"bytes"
	"os"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
)

func TestLockedNebulaHostAuthorization(t *testing.T) {
	const fixture = "../../../spec/vectors/nebula-host-key/authorization.cbor"
	rust, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	ed, ml, member := fixtureKeys(t, 0x30)
	deployment := repeatedBytes32(0x31)
	host := repeatedBytes32(0x32)
	binding := nebulaHostBinding(deployment, member)
	envelope, err := cose.Sign(cose.Hybrid44, appendBytes(nil, host[:]), nebulaHostKeyPurpose, binding[:], ed, ml)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := envelope.Encode()
	if err != nil || !bytes.Equal(wire, rust) {
		t.Fatalf("Go and Rust authorizations differ: %v", err)
	}
	if key, err := VerifyNebulaHostKey(rust, deployment, member); err != nil || key != host {
		t.Fatalf("verify locked host key: %v", err)
	}
	if _, err := VerifyNebulaHostKey(rust, repeatedBytes32(0x33), member); err == nil {
		t.Fatal("accepted authorization for another deployment")
	}
	member.X25519 = repeatedBytes32(0x34)
	if _, err := VerifyNebulaHostKey(rust, deployment, member); err == nil {
		t.Fatal("accepted authorization for a different member sharing the signing keys")
	}
}
