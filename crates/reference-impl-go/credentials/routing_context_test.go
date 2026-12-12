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
			checkControlContext(t, filepath.Join(corpus, name), group.purpose, group.seeds[i], gid, other)
		}
	}
}

func checkControlContext(t *testing.T, path, purpose string, seed byte, binding, other []byte) {
	t.Helper()
	t.Run(filepath.Base(path), func(t *testing.T) {
		wire, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		env, err := cose.Decode(wire, cose.Hybrid44, 36*1024)
		if err != nil {
			t.Fatal(err)
		}
		ed, ml, keys := fixtureKeys(t, seed)
		if err := env.Verify(purpose, binding, keys.Ed25519[:], keys.MLDSA[:]); err != nil {
			t.Fatal(err)
		}
		for _, invalid := range [][]byte{nil, other} {
			if env.Verify(purpose, invalid, keys.Ed25519[:], keys.MLDSA[:]) == nil {
				t.Fatalf("accepted invalid control binding %x", invalid)
			}
		}
		resigned, err := cose.Sign(cose.Hybrid44, env.Payload, purpose, binding, ed, ml)
		if err != nil {
			t.Fatal(err)
		}
		got, err := resigned.Encode()
		if err != nil || !bytes.Equal(wire, got) {
			t.Fatalf("bound control envelope byte mismatch: %v", err)
		}
	})
}

func TestL2GroupContexts(t *testing.T) {
	const corpus = "../../../spec/vectors/l2/positive"
	groupID := bytes.Repeat([]byte{0x4c}, 16)
	other := bytes.Clone(groupID)
	other[15] = 0x4d
	for _, group := range []struct {
		prefix, purpose string
		seeds           []byte
	}{
		{"pairwise-init", "l2-pairwise-init", []byte{0xd0, 0xd1, 0xd2}},
		{"pairwise-resp", "l2-pairwise-response", []byte{0xda, 0xda, 0xda}},
		{"boot-nonce", "l2-boot-nonce", []byte{0xd8, 0xd9}},
		{"group-epoch-envelope", "l2-group-epoch", []byte{0xdb, 0xdb, 0xdb}},
	} {
		for i, seed := range group.seeds {
			name := fmt.Sprintf("%s-%03d.cbor", group.prefix, i+1)
			checkControlContext(t, filepath.Join(corpus, name), group.purpose, seed, groupID, other)
		}
	}
}
