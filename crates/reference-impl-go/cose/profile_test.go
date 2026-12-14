package cose

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fixtureDir = "../../../spec/vectors/cose/interop"

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	if s == "-" {
		return nil
	}
	b, e := hex.DecodeString(s)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestIndependentRustAndGoFixtures(t *testing.T) {
	for _, producer := range []string{"rust", "go"} {
		manifest, e := os.ReadFile(filepath.Join(fixtureDir, producer+"-public-keys.tsv"))
		if e != nil {
			t.Fatal(e)
		}
		count := 0
		for _, line := range strings.Split(string(manifest), "\n") {
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Split(line, "\t")
			if len(fields) != 6 {
				t.Fatal("bad manifest")
			}
			count++
			t.Run(fields[0], func(t *testing.T) {
				wire, e := os.ReadFile(filepath.Join(fixtureDir, fields[0]))
				if e != nil {
					t.Fatal(e)
				}
				env, e := Decode(wire, Scheme(fields[1]), 1024*1024)
				if e != nil {
					t.Fatal(e)
				}
				binding, ed, ml := unhex(t, fields[3]), unhex(t, fields[4]), unhex(t, fields[5])
				if e = env.Verify(fields[2], binding, ed, ml); e != nil {
					t.Fatal(e)
				}
				out, e := env.Encode()
				if e != nil || !bytes.Equal(out, wire) {
					t.Fatal("byte equality failed", e)
				}
				if env.Verify("offline-offer", binding, ed, ml) == nil {
					t.Fatal("wrong purpose accepted")
				}
				if env.Verify(fields[2], append(bytes.Clone(binding), '!'), ed, ml) == nil {
					t.Fatal("wrong binding accepted")
				}
				for _, part := range []*[]byte{&env.Payload, &env.EdSignature, &env.MLSignature} {
					if len(*part) == 0 {
						continue
					}
					(*part)[0] ^= 1
					if env.Verify(fields[2], binding, ed, ml) == nil {
						t.Fatal("tampering accepted")
					}
					(*part)[0] ^= 1
				}
				external, _ := ExternalAAD(fields[2], binding)
				if ed25519.Verify(ed, env.Payload, env.EdSignature) {
					t.Fatal("bare payload signature")
				}
				if env.Scheme != Sign1 {
					header, _, params, _ := parameters(env.Scheme)
					// Both protected maps matter and each leg uses its own structure.
					if ed25519.Verify(ed, input(env.Scheme, header, external, env.Payload), env.EdSignature) {
						t.Fatal("Ed signature accepts ML header")
					}
					pk, e := mldsa.NewPublicKey(params, ml)
					if e != nil {
						t.Fatal(e)
					}
					if mldsa.Verify(pk, input(env.Scheme, edHeader, external, env.Payload), env.MLSignature, nil) == nil {
						t.Fatal("ML signature accepts Ed header")
					}
				}
				for _, bad := range [][]byte{append(bytes.Clone(wire), 0), append([]byte{0xd8, 0x62}, wire...), append([]byte{0x98, 0x04}, wire[1:]...), wire[:len(wire)-1]} {
					if _, e := Decode(bad, env.Scheme, 1024*1024); e == nil {
						t.Fatal("malformed profile accepted")
					}
				}
				if _, e := Decode(wire, env.Scheme, len(wire)-1); e == nil {
					t.Fatal("receiver budget ignored")
				}
			})
		}
		if count != 6 {
			t.Fatalf("%s manifest has %d entries, expected 6", producer, count)
		}
	}
}
func TestLockedProfileNegatives(t *testing.T) {
	files, e := filepath.Glob("../../../spec/vectors/cose/negative/*.cbor")
	if e != nil || len(files) != 6 {
		t.Fatal("negative corpus missing", e)
	}
	for _, file := range files {
		wire, e := os.ReadFile(file)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = Decode(wire, Hybrid44, 1024*1024); e == nil {
			t.Errorf("accepted %s", file)
		}
	}
}
func TestBoundsAndHeaderMovement(t *testing.T) {
	for _, p := range [][]byte{{0x5a, 0xff, 0xff, 0xff, 0xff}, {0x5b, 0, 0, 0, 0, 0, 0, 0, 0}, {0x58, 0}, {0x59, 0, 24}, {0x5f}} {
		r := reader{data: p}
		if _, e := r.bstr(); e == nil {
			t.Errorf("unbounded or noncanonical bstr accepted: %x", p)
		}
	}
	wire, e := os.ReadFile(filepath.Join(fixtureDir, "rust-hybrid44-empty.cbor"))
	if e != nil {
		t.Fatal(e)
	}
	// First unprotected map starts immediately after array + bstr(bodyHeader).
	pos := 1 + 2 + len(bodyHeader)
	changed := append(bytes.Clone(wire[:pos]), 0xa1, 0x01, 0x32)
	changed = append(changed, wire[pos+1:]...)
	if _, e = Decode(changed, Hybrid44, 1024*1024); e == nil {
		t.Fatal("unprotected algorithm accepted")
	}
	if _, e = ExternalAAD("member-vc", make([]byte, MaxBinding+1)); e == nil {
		t.Fatal("unbounded binding")
	}
	if _, e = ExternalAAD("sender-chosen", nil); e == nil {
		t.Fatal("unregistered purpose")
	}
}

func TestNoncanonicalEmbeddedAndCriticalProtectedHeaders(t *testing.T) {
	wire, err := os.ReadFile(filepath.Join(fixtureDir, "rust-hybrid44-empty.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	signatureHeader := []byte{0x83, 0x43, 0xa1, 0x01, 0x32, 0xa0}
	at := bytes.Index(wire, signatureHeader)
	if at < 0 {
		t.Fatal("fixture signature header missing")
	}
	for _, header := range [][]byte{
		{0x83, 0x44, 0xa1, 0x18, 0x01, 0x32, 0xa0},                   // nonshortest label
		{0x83, 0x45, 0xa2, 0x01, 0x32, 0x01, 0x32, 0xa0},             // duplicate alg
		{0x83, 0x43, 0xa1, 0x01, 0x27, 0xa0},                         // legacy -8 algorithm
		{0x83, 0x47, 0xa2, 0x01, 0x32, 0x02, 0x81, 0x18, 0x2a, 0xa0}, // unsupported crit
	} {
		changed := append(bytes.Clone(wire[:at]), header...)
		changed = append(changed, wire[at+len(signatureHeader):]...)
		if _, err = Decode(changed, Hybrid44, 1024*1024); err == nil {
			t.Fatalf("accepted protected mutation %x", header)
		}
	}
}

func TestAdmissionAudienceExternalAAD(t *testing.T) {
	wire, err := os.ReadFile("../../../spec/vectors/cose/admission-audience.tsv")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, line := range strings.Split(strings.TrimSpace(string(wire)), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 3 {
			t.Fatal("invalid audience fixture")
		}
		audience := unhex(t, fields[1])
		if len(audience) != 32 {
			t.Fatal("invalid audience length")
		}
		aad, err := ExternalAAD(fields[0], audience)
		if err != nil || !bytes.Equal(aad, unhex(t, fields[2])) {
			t.Fatalf("audience context differs for %s: %v", fields[0], err)
		}
		checked++
	}
	if checked != 8 {
		t.Fatalf("checked %d audience cases, want 8", checked)
	}
}
