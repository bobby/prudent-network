package credentials

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSiteRootTransitionClaimByteEquality(t *testing.T) {
	const vectors = "../../../spec/vectors/site-root-transition"
	for kind, name := range []string{"scheduled", "recovery"} {
		t.Run(name, func(t *testing.T) {
			payload := appendHead(nil, 5, 11)
			payload = appendHead(appendHead(payload, 0, 0), 0, 1)
			payload = appendText(appendHead(payload, 0, 1), "did:web:site-a.example")
			payload = appendBytes(appendHead(payload, 0, 2), bytes.Repeat([]byte{0x21}, 32))
			payload = appendHead(appendHead(payload, 0, 3), 0, 4)
			payload = appendBytes(appendHead(payload, 0, 4), bytes.Repeat([]byte{0x22}, 32))
			payload = appendHead(appendHead(payload, 0, 5), 0, 5)
			keys := bytes.Join([][]byte{
				bytes.Repeat([]byte{0x31}, 32),
				bytes.Repeat([]byte{0x32}, 1312),
				bytes.Repeat([]byte{0x33}, 32),
				bytes.Repeat([]byte{0x34}, 1184),
			}, nil)
			payload = appendBytes(appendHead(payload, 0, 6), keys)
			payload = appendBytes(appendHead(payload, 0, 7), bytes.Repeat([]byte{0x23}, 32))
			payload = appendHead(appendHead(payload, 0, 8), 0, uint64(kind+1))
			payload = appendHead(appendHead(payload, 0, 9), 0, 1_700_000_000_000)
			payload = appendHead(appendHead(payload, 0, 10), 0, 1_700_000_060_000)

			expected, err := os.ReadFile(filepath.Join(vectors, name+".cbor"))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(payload, expected) {
				t.Fatal("claim bytes differ from the locked fixture")
			}
			expectedID, err := os.ReadFile(filepath.Join(vectors, name+".sha256"))
			if err != nil {
				t.Fatal(err)
			}
			preimage := binary.BigEndian.AppendUint64(
				[]byte("prudent-site-root-transition-event-v1\x00"), uint64(len(payload)),
			)
			digest := sha256.Sum256(append(preimage, payload...))
			if hex.EncodeToString(digest[:]) != strings.TrimSpace(string(expectedID)) {
				t.Fatal("event ID differs from the locked fixture")
			}
		})
	}
}
