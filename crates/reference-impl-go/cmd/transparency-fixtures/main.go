// Generates public synthetic reciprocal anchor fixtures. Never live keys.
package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	t "github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
	"os"
	"path/filepath"
)

func main() {
	root := flag.String("vectors", "../../spec/vectors", "vector root")
	flag.Parse()
	if err := run(*root); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run(root string) error {
	dir := filepath.Join(root, "transparency")
	w, e := t.ReadWitness(filepath.Join(dir, "rust-witness.json"))
	if e != nil {
		return e
	}
	w.AnchorSeed = hex.EncodeToString(makeSeed())
	w.EntryFile = "go-entry.json"
	w.RequestFile = "go-request.json"
	digest, e := w.Compute(root)
	if e != nil {
		return e
	}
	seed, e := t.Hex32(w.AnchorSeed)
	if e != nil {
		return e
	}
	anchor, e := t.Sign(digest, seed)
	if e != nil {
		return e
	}
	entry, e := anchor.Entry(digest)
	if e != nil {
		return e
	}
	request, e := anchor.Request(digest)
	if e != nil {
		return e
	}
	leaf := t.Leaf(entry)
	w.Commitment = hex.EncodeToString(digest[:])
	w.AnchorPublic = hex.EncodeToString(anchor.Public[:])
	w.AnchorSignature = hex.EncodeToString(anchor.Signature[:])
	w.LeafHash = hex.EncodeToString(leaf[:])
	if e = os.WriteFile(filepath.Join(dir, w.EntryFile), entry, 0644); e != nil {
		return e
	}
	if e = os.WriteFile(filepath.Join(dir, w.RequestFile), request, 0644); e != nil {
		return e
	}
	b, e := json.MarshalIndent(w, "", "  ")
	if e != nil {
		return e
	}
	return os.WriteFile(filepath.Join(dir, "go-witness.json"), append(b, '\n'), 0644)
}
func makeSeed() []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = 0xd1
	}
	return b
}
