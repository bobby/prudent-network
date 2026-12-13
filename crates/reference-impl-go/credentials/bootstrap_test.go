package credentials

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
)

func TestSignedBootstrapListRustVector(t *testing.T) {
	wire, err := os.ReadFile(filepath.Join("../../../spec/vectors/bootstrap/positive", "signed-bootstrap-list-001.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	signed, err := DecodeSignedBootstrap(wire)
	if err != nil {
		t.Fatal(err)
	}
	env, err := cose.Decode(signed.Envelope, cose.Hybrid44, maxBootstrapCOSE)
	if err != nil {
		t.Fatal(err)
	}
	list, err := DecodeBootstrapList(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	address := netip.MustParseAddrPort("192.0.2.1:4242")
	if list.NetworkGID != ([5]byte{0x64, 0x64, 0x64, 0x64, 0x64}) || list.ValidFromMS != 1_700_000_000_000 ||
		list.ValidUntilMS != 1_900_000_000_000 || len(list.Peers) != 1 || len(list.Peers[0].Addresses) != 1 ||
		list.Peers[0].Addresses[0] != address || list.Peers[0].Comment == nil ||
		*list.Peers[0].Comment != "locked-vector-fixture-peer" || list.Peers[0].Thumbprint != repeatedBytes32(0xb0) {
		t.Fatalf("unexpected list contents: %+v", list)
	}
	payload, err := list.Encode()
	if err != nil || !bytes.Equal(payload, env.Payload) {
		t.Fatalf("inner bootstrap list differs from Rust: %v", err)
	}
	ed, ml, keys := fixtureKeys(t, 0x64)
	if err := env.Verify("bootstrap-list", nil, keys.Ed25519[:], keys.MLDSA[:]); err != nil {
		t.Fatal(err)
	}
	regenerated, err := cose.Sign(cose.Hybrid44, payload, "bootstrap-list", nil, ed, ml)
	if err != nil {
		t.Fatal(err)
	}
	signed.Envelope, err = regenerated.Encode()
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := signed.Encode()
	if err != nil || !bytes.Equal(encoded, wire) {
		t.Fatalf("re-signed outer bootstrap differs from Rust: %v", err)
	}
}

func TestBootstrapListRejectsMalformedInnerLists(t *testing.T) {
	peer := BootstrapPeer{
		Addresses: []netip.AddrPort{
			netip.MustParseAddrPort("[fe80::1%42]:4242"),
			netip.MustParseAddrPort("[2001:db8::1]:4242"),
			netip.MustParseAddrPort("192.0.2.1:4242"),
		},
	}
	list := BootstrapList{ValidFromMS: 1, ValidUntilMS: 2, Peers: []BootstrapPeer{peer}}
	wire, err := list.Encode()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeBootstrapList(wire)
	if err != nil || len(decoded.Peers) != 1 || decoded.Peers[0].Addresses[0] != peer.Addresses[0] {
		t.Fatalf("numeric IPv6 scope or address failed: %v", err)
	}
	for _, c := range []struct {
		name string
		wire []byte
	}{
		{"unknown field", append(append([]byte{0xa6}, wire[1:]...), 0x69, 'u', 'n', 'e', 'x', 'p', 'e', 'c', 't', 'd', 0xf5)},
		{"truncated", wire[:len(wire)-1]},
		{"oversized", make([]byte, maxBootstrapListBytes+1)},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := DecodeBootstrapList(c.wire); err == nil {
				t.Fatal("accepted malformed list")
			}
		})
	}
	list.Peers[0].Addresses = make([]netip.AddrPort, maxBootstrapAddresses+1)
	if _, err := list.Encode(); !errors.Is(err, errCarrierBounds) {
		t.Fatalf("too many addresses: %v", err)
	}
	list.Peers[0] = peer
	empty := ""
	list.Peers[0].Comment = &empty
	if _, err := list.Encode(); !errors.Is(err, ErrClaim) {
		t.Fatalf("encoded an empty optional comment: %v", err)
	}
}
