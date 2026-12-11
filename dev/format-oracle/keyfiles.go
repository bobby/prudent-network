package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
)

// These known seeds are public test data, never deployment keys.
func keyfiles(dir string, generate bool) {
	seed := bytes.Repeat([]byte{0x31}, 32)
	if generate {
		must(os.MkdirAll(dir, 0755))
		ed := ed25519.NewKeyFromSeed(seed)
		x, err := ecdh.X25519().NewPrivateKey(seed)
		must(err)
		for name, key := range map[string]any{"ed25519": ed, "x25519": x} {
			der, err := x509.MarshalPKCS8PrivateKey(key)
			must(err)
			must(os.WriteFile(filepath.Join(dir, "go-"+name+".pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0644))
		}
		// RFC 8410 requires absent AlgorithmIdentifier parameters, including NULL.
		invalid := append([]byte{0x30, 0x30, 0x02, 0x01, 0x00, 0x30, 0x07, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x05, 0x00, 0x04, 0x22, 0x04, 0x20}, seed...)
		if _, err := x509.ParsePKCS8PrivateKey(invalid); err == nil {
			panic("Go accepted forbidden X25519 parameters")
		}
		must(os.WriteFile(filepath.Join(dir, "go-x25519-null.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: invalid}), 0644))
		return
	}
	for _, producer := range []string{"go", "rust"} {
		for _, kind := range []string{"ed25519", "x25519"} {
			raw, err := os.ReadFile(filepath.Join(dir, producer+"-"+kind+".pem"))
			must(err)
			block, rest := pem.Decode(raw)
			if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
				panic("not exactly one private-key PEM")
			}
			key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			must(err)
			switch sk := key.(type) {
			case ed25519.PrivateKey:
				if kind != "ed25519" || !bytes.Equal(sk.Seed(), seed) {
					panic("unexpected Ed25519 seed")
				}
			case *ecdh.PrivateKey:
				if kind != "x25519" || sk.Curve() != ecdh.X25519() || !bytes.Equal(sk.Bytes(), seed) {
					panic("unexpected X25519 key")
				}
			default:
				panic("unexpected PKCS8 key type")
			}
			fmt.Printf("%s %s: Go standard PKCS8 parser accepted exact expected key\n", producer, kind)
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, "go-x25519-null.pem"))
	must(err)
	block, _ := pem.Decode(raw)
	if _, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		panic("Go accepted forbidden parameters")
	}
}
