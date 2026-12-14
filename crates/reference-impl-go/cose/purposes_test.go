package cose

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var regeneratePurposeEnvelopes = flag.Bool("regenerate-purpose-envelopes", false, "write the reciprocal COSE purpose envelope digests")

func TestRegisteredPurposeWitnesses(t *testing.T) {
	const corpus = "../../../spec/vectors/cose"
	inputs, err := os.ReadFile(filepath.Join(corpus, "purpose-inputs.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	ed := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x91}, 32))
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{0x92}, 32))
	if err != nil {
		t.Fatal(err)
	}
	edPublic := ed.Public().(ed25519.PublicKey)
	payload := []byte("public COSE purpose witness\x00\xff")
	var digests strings.Builder
	digests.WriteString("# purpose\tbinding\tcose_wire_sha256\n")
	for line := range strings.SplitSeq(strings.TrimSpace(string(inputs)), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 6 {
			t.Fatalf("invalid COSE purpose fixture row: %q", line)
		}
		purpose, scheme, bindingName := fields[0], Scheme(fields[1]), fields[2]
		t.Run(purpose+"/"+bindingName, func(t *testing.T) {
			binding := unhex(t, fields[3])
			wantEd, wantML := unhex(t, fields[4]), unhex(t, fields[5])
			aad, err := ExternalAAD(purpose, binding)
			if err != nil {
				t.Fatal(err)
			}
			env, err := Sign(scheme, payload, purpose, binding, ed, ml)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(input(scheme, edHeader, aad, payload), wantEd) ||
				!ed25519.Verify(edPublic, wantEd, env.EdSignature) {
				t.Fatal("Ed25519 did not sign the independent RFC 9052 input")
			}
			var mlPublic []byte
			if scheme == Hybrid44 {
				mlPublic = ml.PublicKey().Bytes()
				if !bytes.Equal(input(scheme, ml44Header, aad, payload), wantML) ||
					mldsa.Verify(ml.PublicKey(), wantML, env.MLSignature, nil) != nil {
					t.Fatal("ML-DSA did not sign the independent RFC 9052 input")
				}
			} else if scheme != Sign1 || len(wantML) != 0 {
				t.Fatal("unexpected COSE profile")
			}
			wire, err := env.Encode()
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := Decode(wire, scheme, len(wire))
			if err != nil {
				t.Fatal(err)
			}
			if err := decoded.Verify(purpose, binding, edPublic, mlPublic); err != nil {
				t.Fatal(err)
			}
			wrongPurpose := "member-vc"
			if purpose == wrongPurpose {
				wrongPurpose = "x-site-trust"
			}
			if decoded.Verify(wrongPurpose, binding, edPublic, mlPublic) == nil ||
				decoded.Verify(purpose, append(bytes.Clone(binding), 0), edPublic, mlPublic) == nil {
				t.Fatal("wrong application purpose or binding accepted")
			}
			fmt.Fprintf(&digests, "%s\t%s\t%x\n", purpose, bindingName, sha256.Sum256(wire))
		})
	}
	if t.Failed() {
		return
	}
	path := filepath.Join(corpus, "purpose-envelope-digests.tsv")
	if *regeneratePurposeEnvelopes {
		if err := os.WriteFile(path, []byte(digests.String()), 0644); err != nil {
			t.Fatal(err)
		}
	}
	locked, err := os.ReadFile(path)
	if err != nil || string(locked) != digests.String() {
		t.Fatalf("COSE purpose envelope digest corpus differs: %v", err)
	}
}
