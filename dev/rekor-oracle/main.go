package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
	common "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	pb "github.com/sigstore/rekor-tiles/v2/pkg/generated/protobuf"
	hr "github.com/sigstore/rekor-tiles/v2/pkg/types/hashedrekord"
	"github.com/sigstore/sigstore/pkg/signature"
	"google.golang.org/protobuf/encoding/protojson"
	"os"
	"path/filepath"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: rekor-oracle <transparency-vector-directory>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run(dir string) error {
	for _, producer := range []string{"rust", "go"} {
		request, err := os.ReadFile(filepath.Join(dir, producer+"-request.json"))
		if err != nil {
			return err
		}
		var req pb.CreateEntryRequest
		if err = protojson.Unmarshal(request, &req); err != nil {
			return err
		}
		record := req.GetHashedRekordRequestV002()
		registry, err := signature.NewAlgorithmRegistryConfig([]common.PublicKeyDetails{common.PublicKeyDetails_PKIX_ED25519_PH})
		if err != nil {
			return err
		}
		entry, err := hr.ToLogEntry(record, registry)
		if err != nil {
			return fmt.Errorf("upstream validation %s: %w", producer, err)
		}
		raw, err := protojson.Marshal(entry)
		if err != nil {
			return err
		}
		canonical, err := jsoncanonicalizer.Transform(raw)
		if err != nil {
			return err
		}
		expected, err := os.ReadFile(filepath.Join(dir, producer+"-entry.json"))
		if err != nil {
			return err
		}
		if !bytes.Equal(canonical, expected) {
			return fmt.Errorf("entry mismatch %s: got %s", producer, canonical)
		}
		leaf, err := hr.ToEntryHash(record.Digest, record.Signature)
		if err != nil {
			return err
		}
		manifestBytes, err := os.ReadFile(filepath.Join(dir, producer+"-witness.json"))
		if err != nil {
			return err
		}
		var witness struct {
			Leaf string `json:"leaf_hash"`
		}
		if err = json.Unmarshal(manifestBytes, &witness); err != nil {
			return err
		}
		if hex.EncodeToString(leaf) != witness.Leaf {
			return fmt.Errorf("upstream leaf differs for %s", producer)
		}
		record.Digest[0] ^= 1
		if _, err = hr.ToLogEntry(record, registry); err == nil {
			return fmt.Errorf("upstream accepted tampered digest for %s", producer)
		}
		fmt.Printf("%s: real Rekor v2.4.9 ToLogEntry accepted Ed25519ph; canonical entry matched; leaf=%s\n", producer, hex.EncodeToString(leaf))
	}
	return nil
}
