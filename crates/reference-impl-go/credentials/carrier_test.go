package credentials

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const carrierCorpus = "../../../spec/vectors/admission-carriers"

func TestLockedAdmissionCarriers(t *testing.T) {
	for directory, expected := range map[string]int{"positive": 4, "negative": 23} {
		files, err := filepath.Glob(filepath.Join(carrierCorpus, directory, "*.cbor"))
		if err != nil || len(files) != expected {
			t.Fatalf("%s corpus: found %d, want %d: %v", directory, len(files), expected, err)
		}
		for _, file := range files {
			name := filepath.Base(file)
			t.Run(name, func(t *testing.T) {
				wire, err := os.ReadFile(file)
				if err != nil {
					t.Fatal(err)
				}
				reencoded, err := roundTripCarrier(t, name, wire)
				if directory == "negative" {
					if err == nil {
						t.Fatal("invalid fixture was accepted")
					}
					return
				}
				if err != nil || !bytes.Equal(wire, reencoded) {
					t.Fatalf("positive did not re-encode byte-for-byte: %v", err)
				}
			})
		}
	}
}

func roundTripCarrier(t *testing.T, name string, wire []byte) ([]byte, error) {
	t.Helper()
	switch {
	case strings.HasPrefix(name, "vc-presentation-"):
		presentation, err := DecodePresentation(wire)
		if err != nil {
			return nil, err
		}
		if len(presentation.Chain) != 3 || len(presentation.Groups) != 1 {
			t.Fatal("incorrect path or Group count")
		}
		return presentation.Encode()
	case strings.HasPrefix(name, "signed-bootstrap-"):
		bootstrap, err := DecodeSignedBootstrap(wire)
		if err != nil {
			return nil, err
		}
		if len(bootstrap.Chain) != 3 || len(bootstrap.Groups) != 1 {
			t.Fatal("incorrect bootstrap path or Group count")
		}
		return bootstrap.Encode()
	case strings.HasPrefix(name, "vc-result-"):
		accepted, err := DecodeAdmissionResult(wire)
		if err != nil {
			return nil, err
		}
		if accepted != (name == "vc-result-accepted.cbor") {
			t.Fatal("incorrect admission decision")
		}
		return EncodeAdmissionResult(accepted), nil
	default:
		t.Fatalf("unknown fixture family: %s", name)
		return nil, nil
	}
}

func TestAdmissionCarrierBounds(t *testing.T) {
	member := make([]byte, maxCarrierCredential)
	emptyEntries := make([][]byte, maxPresentationLinks)
	presentation := Presentation{Member: member, Chain: emptyEntries, Groups: emptyEntries}
	wire, err := presentation.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodePresentation(wire); err != nil {
		t.Fatal(err)
	}
	for name, invalid := range map[string]Presentation{
		"entry": {Member: append(member, 0)},
		"chain": {Chain: append(emptyEntries, nil)},
		"group": {Groups: append(emptyEntries, nil)},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := invalid.Encode(); err == nil {
				t.Fatal("out-of-bounds encoder input accepted")
			}
		})
	}
	chain := make([][]byte, 8)
	for i := range chain {
		chain[i] = member
	}
	if _, err := (Presentation{Chain: chain}).Encode(); err == nil {
		t.Fatal("accepted exactly 512 KiB of payload plus framing")
	}
	if _, err := DecodePresentation(make([]byte, maxCarrierBytes+1)); err == nil {
		t.Fatal("accepted an oversized carrier")
	}
}

func TestAdmissionDecisionEncoding(t *testing.T) {
	for _, accepted := range []bool{true, false} {
		wire := EncodeAdmissionResult(accepted)
		got, err := DecodeAdmissionResult(wire)
		if err != nil || got != accepted {
			t.Fatalf("decision mismatch: %t, %v", got, err)
		}
		if _, err := DecodeAdmissionResult(append(wire, 0)); err == nil {
			t.Fatal("accepted trailing data")
		}
	}
}

func TestSignedBootstrapNestedProfiles(t *testing.T) {
	wire, err := os.ReadFile(filepath.Join(carrierCorpus, "positive", "signed-bootstrap-multihop.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	bootstrap, err := DecodeSignedBootstrap(wire)
	if err != nil {
		t.Fatal(err)
	}
	for field, evidence := range map[string][]byte{
		"envelope": bootstrap.Envelope,
		"signer":   bootstrap.Signer,
		"path":     bootstrap.Chain[0],
		"group":    bootstrap.Groups[0],
	} {
		t.Run(field, func(t *testing.T) {
			// The outer map retains the correct byte string and size. Only
			// the nested object's versioned map or COSE header is invalid.
			invalid := bytes.Clone(wire)
			offset := bytes.Index(invalid, evidence)
			if offset < 0 {
				t.Fatal("missing nested fixture")
			}
			invalid[offset] = 0xf6
			if _, err := DecodeSignedBootstrap(invalid); err == nil {
				t.Fatal("accepted invalid nested wire profile")
			}
		})
	}
}
