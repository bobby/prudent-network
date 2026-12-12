package credentials

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
)

func TestRoutingNetworkContexts(t *testing.T) {
	const corpus = "../../../spec/vectors/routing/positive"
	gid := []byte{0xfe, 0xed, 0xc0, 0xde, 0x42}
	other := []byte{0xfe, 0xed, 0xc0, 0xde, 0x43}
	for _, group := range []struct {
		purpose string
		seeds   []byte
		suffix  []string
	}{
		{"root-announcement", []byte{0xb0, 0xb1, 0xb2, 0xb3, 0xb4}, []string{"001", "002", "003", "004", "005"}},
		{"peer-advertisement", []byte{0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc0, 0xc1}, []string{"001", "002", "003", "004", "005", "gateway-001", "federated-001"}},
	} {
		for i, suffix := range group.suffix {
			name := fmt.Sprintf("%s-%s.cbor", group.purpose, suffix)
			t.Run(name, func(t *testing.T) {
				wire, err := os.ReadFile(filepath.Join(corpus, name))
				if err != nil {
					t.Fatal(err)
				}
				env, err := cose.Decode(wire, cose.Hybrid44, 36*1024)
				if err != nil {
					t.Fatal(err)
				}
				ed, ml, keys := fixtureKeys(t, group.seeds[i])
				if err := env.Verify(group.purpose, gid, keys.Ed25519[:], keys.MLDSA[:]); err != nil {
					t.Fatal(err)
				}
				for _, invalid := range [][]byte{nil, other} {
					if env.Verify(group.purpose, invalid, keys.Ed25519[:], keys.MLDSA[:]) == nil {
						t.Fatalf("accepted invalid network binding %x", invalid)
					}
				}
				resigned, err := cose.Sign(cose.Hybrid44, env.Payload, group.purpose, gid, ed, ml)
				if err != nil {
					t.Fatal(err)
				}
				got, err := resigned.Encode()
				if err != nil || !bytes.Equal(wire, got) {
					t.Fatalf("network-bound envelope byte mismatch: %v", err)
				}
			})
		}
	}
}
