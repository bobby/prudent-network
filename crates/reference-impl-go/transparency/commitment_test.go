package transparency

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

const vectors = "../../../spec/vectors"

func TestIndependentWitnesses(t *testing.T) {
	for _, producer := range []string{"rust", "go"} {
		t.Run(producer, func(t *testing.T) {
			dir := filepath.Join(vectors, "transparency")
			w, e := ReadWitness(filepath.Join(dir, producer+"-witness.json"))
			if e != nil {
				t.Fatal(e)
			}
			digest, e := w.Compute(vectors)
			if e != nil {
				t.Fatal(e)
			}
			if hex.EncodeToString(digest[:]) != w.Commitment {
				t.Fatal("commitment mismatch")
			}
			key, e := Hex32(w.AnchorPublic)
			if e != nil {
				t.Fatal(e)
			}
			sig, e := hex.DecodeString(w.AnchorSignature)
			if e != nil || len(sig) != 64 {
				t.Fatal("bad signature witness")
			}
			a := Anchor{Public: key}
			copy(a.Signature[:], sig)
			if e = a.Verify(digest); e != nil {
				t.Fatal(e)
			}
			seed, e := Hex32(w.AnchorSeed)
			if e != nil {
				t.Fatal(e)
			}
			re, e := Sign(digest, seed)
			if e != nil || re != a {
				t.Fatal("deterministic signature mismatch", e)
			}
			entry, e := a.Entry(digest)
			if e != nil {
				t.Fatal(e)
			}
			locked, e := os.ReadFile(filepath.Join(dir, w.EntryFile))
			if e != nil || !bytes.Equal(entry, locked) {
				t.Fatal("entry mismatch", e)
			}
			request, e := a.Request(digest)
			if e != nil {
				t.Fatal(e)
			}
			locked, e = os.ReadFile(filepath.Join(dir, w.RequestFile))
			if e != nil || !bytes.Equal(request, locked) {
				t.Fatal("request mismatch", e)
			}
			leaf := Leaf(entry)
			if hex.EncodeToString(leaf[:]) != w.LeafHash {
				t.Fatal("wrong real-entry leaf")
			}
			digest[0] ^= 1
			if a.Verify(digest) == nil {
				t.Fatal("wrong content accepted")
			}
		})
	}
}
func TestFramingEveryFieldAndBudgets(t *testing.T) {
	ctx := []byte("expected context")
	var issuer, log, opening [32]byte
	artifact := []byte("bounded signed artifact")
	expected, e := Digest(ctx, issuer, log, opening, artifact)
	if e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 5; i++ {
		c := bytes.Clone(ctx)
		a := bytes.Clone(artifact)
		is, l, o := issuer, log, opening
		switch i {
		case 0:
			c[0] ^= 1
		case 1:
			is[0] ^= 1
		case 2:
			l[0] ^= 1
		case 3:
			o[0] ^= 1
		case 4:
			a[0] ^= 1
		}
		got, e := Digest(c, is, l, o, a)
		if e != nil || got == expected {
			t.Fatalf("field %d not bound: %v", i, e)
		}
	}
	if _, e = Digest(make([]byte, MaxContext+1), issuer, log, opening, artifact); e == nil {
		t.Fatal("context budget")
	}
	if _, e = Digest(ctx, issuer, log, opening, make([]byte, MaxArtifact+1)); e == nil {
		t.Fatal("artifact budget")
	}
	if _, e = Digest(ctx, issuer, log, opening, nil); e == nil {
		t.Fatal("empty artifact")
	}
}
