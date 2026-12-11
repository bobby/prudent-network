// ADR-0109: independent standard X.509/ML-DSA and embedded COSE witness.
// This is not a full Go QUIC/admission peer.
package cose

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const certDir = "../../../spec/vectors/tls"

var certGID = []byte{0xa1, 2, 3, 4, 5}

func certificateBinding(wire, gid []byte, now uint64) (*x509.Certificate, []byte, tlsBinding, error) {
	var expected tlsBinding
	if len(wire) > 16384 {
		return nil, nil, expected, errProfile
	}
	cert, err := x509.ParseCertificate(wire)
	if err != nil {
		return nil, nil, expected, err
	}
	pub, ok := cert.PublicKey.(*mldsa.PublicKey)
	if !ok || cert.SignatureAlgorithm != x509.MLDSA44 || len(pub.Bytes()) != 1312 || cert.Version != 3 || !bytes.Equal(cert.RawIssuer, cert.RawSubject) {
		return nil, nil, expected, errProfile
	}
	if err = cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		return nil, nil, expected, err
	}
	if cert.NotBefore.Unix() < 0 || cert.NotAfter.Unix() <= cert.NotBefore.Unix() || now < uint64(cert.NotBefore.Unix()) || now >= uint64(cert.NotAfter.Unix()) {
		return nil, nil, expected, errProfile
	}
	if len(cert.Extensions) > 16 {
		return nil, nil, expected, errProfile
	}
	seen := map[string]bool{}
	fields := map[int][]byte{}
	for _, ext := range cert.Extensions {
		oid := ext.Id.String()
		if seen[oid] || ext.Critical {
			return nil, nil, expected, errProfile
		}
		seen[oid] = true
		for field, size := range map[int]int{1: 32, 2: 1312, 3: 32, 4: 1184, 5: 5120} {
			if !ext.Id.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1, 1, field}) {
				continue
			}
			if len(ext.Value) > size+4 {
				return nil, nil, expected, errProfile
			}
			var inner []byte
			rest, err := asn1.Unmarshal(ext.Value, &inner)
			if err != nil || len(rest) != 0 || len(inner) > size || (field != 5 && len(inner) != size) {
				return nil, nil, expected, errProfile
			}
			fields[field] = inner
		}
	}
	for i := 1; i <= 5; i++ {
		if fields[i] == nil {
			return nil, nil, expected, errProfile
		}
	}
	ikm := append(bytes.Clone(fields[1]), fields[2]...)
	ikm = append(ikm, fields[3]...)
	ikm = append(ikm, fields[4]...)
	subject := sha256.Sum256(ikm)
	iid, err := hkdf.Key(sha256.New, ikm, append(bytes.Clone(gid), []byte("mesh-routing-v1-iid")...), "", 10)
	if err != nil {
		return nil, nil, expected, err
	}
	address := append(append([]byte{0xfd}, gid...), iid...)
	if len(cert.IPAddresses) != 1 || !bytes.Equal(cert.IPAddresses[0].To16(), address) || cert.Subject.CommonName != cert.IPAddresses[0].String() {
		return nil, nil, expected, errors.New("L15 CN/SAN binding")
	}
	expected = tlsBinding{key: pub.Bytes(), subject: subject[:], gid: gid, address: address, start: uint64(cert.NotBefore.Unix()), end: uint64(cert.NotAfter.Unix())}
	if err = tlsBound(fields[5], expected, now, fields[1], fields[2]); err != nil {
		return nil, nil, expected, err
	}
	return cert, fields[5], expected, nil
}

func TestIndependentMLDSACertificates(t *testing.T) {
	metadata, err := os.ReadFile(filepath.Join(certDir, "synthetic-public-keys.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string][]byte{}
	for _, line := range strings.Split(string(metadata), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) != 2 {
			t.Fatal("metadata")
		}
		keys[parts[0]] = unhex(t, parts[1])
	}
	var firstAddress []byte
	for _, name := range []string{"current", "rotated", "other-identity"} {
		t.Run(name, func(t *testing.T) {
			wire, err := os.ReadFile(filepath.Join(certDir, "positive", name+".der"))
			if err != nil {
				t.Fatal(err)
			}
			cert, envelope, expected, err := certificateBinding(wire, certGID, 1700000000)
			if err != nil {
				t.Fatal(err)
			}
			edSeed, mlSeed, tlsSeed := byte(0x61), byte(0x62), byte(0x66)
			prefix := "current"
			if name == "rotated" {
				tlsSeed = 0x67
			}
			if name == "other-identity" {
				edSeed = 0x71
				mlSeed = 0x72
				tlsSeed = 0x68
				prefix = "other"
			}
			ed := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{edSeed}, 32))
			ml, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{mlSeed}, 32))
			if err != nil {
				t.Fatal(err)
			}
			dedicated, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{tlsSeed}, 32))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(expected.key, dedicated.PublicKey().Bytes()) || !bytes.Equal(ed.Public().(ed25519.PublicKey), keys[prefix+"_ed25519"]) || !bytes.Equal(ml.PublicKey().Bytes(), keys[prefix+"_mldsa"]) {
				t.Fatal("independent key derivation")
			}
			produced, err := Sign(Hybrid44, tlsEncode(expected), "tls-key-delegation", nil, ed, ml)
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := produced.Encode()
			if err != nil || !bytes.Equal(encoded, envelope) {
				t.Fatal("independent embedded envelope byte equality", err)
			}
			if name == "current" {
				firstAddress = bytes.Clone(expected.address)
			} else if (name == "rotated") != bytes.Equal(firstAddress, expected.address) {
				t.Fatal("rotation/identity binding")
			}
			if _, _, _, err := certificateBinding(wire, certGID, uint64(cert.NotBefore.Unix())); err != nil {
				t.Fatal("inclusive start", err)
			}
			if _, _, _, err := certificateBinding(wire, certGID, uint64(cert.NotAfter.Unix())); err == nil {
				t.Fatal("exclusive end")
			}
		})
	}

	// A frozen negative must remain a genuinely signed historical certificate,
	// not merely malformed input that would fail regardless of the new policy.
	legacy, err := os.ReadFile(filepath.Join(certDir, "negative", "delegated-ed25519.der"))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(legacy)
	if hex.EncodeToString(digest[:]) != "2ef946009ad6c5e15dc3034dc172dd9c4280d46675e1a00c7577a79db626cca7" {
		t.Fatal("historical certificate drift")
	}
	old, err := x509.ParseCertificate(legacy)
	if err != nil {
		t.Fatal(err)
	}
	oldKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x65}, 32)).Public().(ed25519.PublicKey)
	if old.SignatureAlgorithm != x509.PureEd25519 || !bytes.Equal(old.PublicKey.(ed25519.PublicKey), oldKey) {
		t.Fatal("historical classical key")
	}
	if err := old.CheckSignature(old.SignatureAlgorithm, old.RawTBSCertificate, old.Signature); err != nil {
		t.Fatal("historical standard self-signature", err)
	}

	files, err := filepath.Glob(filepath.Join(certDir, "negative", "*.der"))
	if err != nil || len(files) != 4 {
		t.Fatal("negative corpus", err, len(files))
	}
	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			wire, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, _, err := certificateBinding(wire, certGID, 1700000000); err == nil {
				t.Fatal("negative accepted")
			}
		})
	}
}
