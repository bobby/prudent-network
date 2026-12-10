// Emit public synthetic reciprocal COSE fixtures, never deployment keys.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/hex"
	"flag"
	"fmt"
	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"os"
	"path/filepath"
)

func main() {
	dir := flag.String("out", "../../spec/vectors/cose/interop", "output directory")
	flag.Parse()
	if err := run(*dir); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run(dir string) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	ed := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x91}, 32))
	manifest := "# file\tscheme\tpurpose\tbinding_hex\ted_public_hex\tml_public_hex\n"
	for _, bound := range []bool{false, true} {
		binding := []byte{}
		suffix := "empty"
		if bound {
			binding = []byte("expected community/network context")
			suffix = "bound"
		}
		for _, scheme := range []cose.Scheme{cose.Hybrid44, cose.Hybrid65, cose.Sign1} {
			purpose := "member-vc"
			var ml *mldsa.PrivateKey
			var mp []byte
			var err error
			if scheme == cose.Sign1 {
				purpose = "did-document"
			} else {
				params := mldsa.MLDSA44()
				if scheme == cose.Hybrid65 {
					params = mldsa.MLDSA65()
				}
				ml, err = mldsa.NewPrivateKey(params, bytes.Repeat([]byte{0x92}, 32))
				if err != nil {
					return err
				}
				mp = ml.PublicKey().Bytes()
			}
			env, err := cose.Sign(scheme, []byte("public independent COSE witness\x00\xff"), purpose, binding, ed, ml)
			if err != nil {
				return err
			}
			wire, err := env.Encode()
			if err != nil {
				return err
			}
			name := fmt.Sprintf("go-%s-%s.cbor", scheme, suffix)
			if err = os.WriteFile(filepath.Join(dir, name), wire, 0644); err != nil {
				return err
			}
			manifest += fmt.Sprintf("%s\t%s\t%s\t%s\t%s\t%s\n", name, scheme, purpose, hex.EncodeToString(binding), hex.EncodeToString(ed.Public().(ed25519.PublicKey)), mlHex(mp))
		}
	}
	return os.WriteFile(filepath.Join(dir, "go-public-keys.tsv"), []byte(manifest), 0644)
}

func mlHex(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return hex.EncodeToString(b)
}
