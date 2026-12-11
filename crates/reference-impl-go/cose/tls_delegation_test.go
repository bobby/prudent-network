// Independent bounded numeric-map/COSE oracle for ADR-0108. No runtime TLS claim.
package cose

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const tlsDir = "../../../spec/vectors/tls-delegation"
const tlsCalendarEnd = 253402300799

type tlsBinding struct {
	key, subject, gid, address []byte
	start, end                 uint64
}

func tlsPayload(wire []byte) (tlsBinding, error) {
	var out tlsBinding
	if len(wire) > 2048 {
		return out, errFlat
	}
	r := flatReader{wire: wire}
	kind, count, err := r.head()
	if err != nil || kind != 5 || count != 9 {
		return out, errFlat
	}
	for field := uint64(0); field < 9; field++ {
		kind, key, err := r.head()
		if err != nil || kind != 0 || key != field {
			return out, errFlat
		}
		kind, n, err := r.head()
		if err != nil {
			return out, err
		}
		if field == 0 || field == 2 || field == 7 || field == 8 {
			if kind != 0 {
				return out, errFlat
			}
			switch field {
			case 0:
				if n != 1 {
					return out, errFlat
				}
			case 2:
				if n != 0x0904 {
					return out, errFlat
				}
			case 7:
				out.start = n
			case 8:
				out.end = n
			}
			continue
		}
		expected := uint64(0)
		switch field {
		case 1:
			expected = 18
		case 3:
			expected = 1312
		case 4:
			expected = 32
		case 5:
			expected = 5
		case 6:
			expected = 16
		}
		if n != expected || n > uint64(len(wire)-r.pos) || (field == 1 && kind != 3) || (field != 1 && kind != 2) {
			return out, errFlat
		}
		data := wire[r.pos : r.pos+int(n)]
		r.pos += int(n)
		switch field {
		case 1:
			if string(data) != "tls-key-delegation" {
				return out, errFlat
			}
		case 3:
			out.key = data
		case 4:
			out.subject = data
		case 5:
			out.gid = data
		case 6:
			out.address = data
		}
	}
	if r.pos != len(wire) || out.start >= out.end || out.end > tlsCalendarEnd {
		return out, errFlat
	}
	return out, nil
}

func tlsUint(out []byte, n uint64) []byte {
	switch {
	case n < 24:
		return append(out, byte(n))
	case n <= 255:
		return append(out, 0x18, byte(n))
	case n <= 65535:
		return binary.BigEndian.AppendUint16(append(out, 0x19), uint16(n))
	case n <= 0xffffffff:
		return binary.BigEndian.AppendUint32(append(out, 0x1a), uint32(n))
	default:
		return binary.BigEndian.AppendUint64(append(out, 0x1b), n)
	}
}
func tlsEncode(claim tlsBinding) []byte {
	out := []byte{0xa9, 0, 1, 1}
	out = item(out, 0x60, []byte("tls-key-delegation"))
	out = append(out, 2)
	out = tlsUint(out, 0x0904)
	for i, field := range [][]byte{claim.key, claim.subject, claim.gid, claim.address} {
		out = append(out, byte(i+3))
		out = item(out, 0x40, field)
	}
	out = tlsUint(append(out, 7), claim.start)
	return tlsUint(append(out, 8), claim.end)
}
func (claim tlsBinding) matches(expected tlsBinding, now uint64) bool {
	return bytes.Equal(claim.key, expected.key) && bytes.Equal(claim.subject, expected.subject) && bytes.Equal(claim.gid, expected.gid) && bytes.Equal(claim.address, expected.address) && claim.start == expected.start && claim.end == expected.end && now >= claim.start && now < claim.end
}
func tlsBound(wire []byte, expected tlsBinding, now uint64, ed, ml []byte) error {
	if len(wire) > 5120 {
		return errProfile
	}
	env, err := Decode(wire, Hybrid44, 5120)
	if err != nil {
		return err
	}
	claim, err := tlsPayload(env.Payload)
	if err != nil {
		return err
	}
	if !claim.matches(expected, now) {
		return errors.New("expected TLS/identity/network/time binding")
	}
	return env.Verify("tls-key-delegation", nil, ed, ml)
}

func TestIndependentTLSDelegationContract(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(tlsDir, "synthetic-public-keys.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	metadata := make(map[string][]byte)
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 2 {
			t.Fatal("metadata")
		}
		metadata[fields[0]] = unhex(t, fields[1])
	}
	ed := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x61}, 32))
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{0x62}, 32))
	if err != nil {
		t.Fatal(err)
	}
	tlsKey, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{0x55}, 32))
	if err != nil {
		t.Fatal(err)
	}
	rotatedKey, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{0x56}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ed.Public().(ed25519.PublicKey), metadata["ed25519"]) || !bytes.Equal(ml.PublicKey().Bytes(), metadata["mldsa"]) || !bytes.Equal(tlsKey.PublicKey().Bytes(), metadata["tls_mldsa"]) {
		t.Fatal("independent public-key derivation")
	}
	ikm := append(bytes.Clone(metadata["ed25519"]), metadata["mldsa"]...)
	ikm = append(ikm, metadata["x25519"]...)
	ikm = append(ikm, metadata["mlkem"]...)
	subject := sha256.Sum256(ikm)
	salt := append(bytes.Clone(metadata["network_gid"]), []byte("mesh-routing-v1-iid")...)
	iid, err := hkdf.Key(sha256.New, ikm, salt, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	address := append(append([]byte{0xfd}, metadata["network_gid"]...), iid...)
	if !bytes.Equal(subject[:], metadata["subject"]) || !bytes.Equal(address, metadata["address"]) {
		t.Fatal("independent L15 cross-binding")
	}
	base := tlsBinding{key: metadata["tls_mldsa"], subject: subject[:], gid: metadata["network_gid"], address: address, start: 1700000000, end: 1700086400}
	for _, name := range []string{"current", "rotated", "calendar-end", "unix-start"} {
		t.Run(name, func(t *testing.T) {
			expected := base
			switch name {
			case "rotated":
				expected.key = rotatedKey.PublicKey().Bytes()
				expected.start += 10
				expected.end += 10
			case "calendar-end":
				expected.start = tlsCalendarEnd - 1
				expected.end = tlsCalendarEnd
			case "unix-start":
				expected.start = 0
				expected.end = 1
			}
			wire, err := os.ReadFile(filepath.Join(tlsDir, "positive", name+".cbor"))
			if err != nil {
				t.Fatal(err)
			}
			if err := tlsBound(wire, expected, expected.start, metadata["ed25519"], metadata["mldsa"]); err != nil {
				t.Fatal(err)
			}
			if tlsBound(wire, expected, expected.end, metadata["ed25519"], metadata["mldsa"]) == nil {
				t.Fatal("exclusive expiry")
			}
			env, err := Decode(wire, Hybrid44, 5120)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(tlsEncode(expected), env.Payload) {
				t.Fatal("independent payload byte equality")
			}
			produced, err := Sign(Hybrid44, tlsEncode(expected), "tls-key-delegation", nil, ed, ml)
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := produced.Encode()
			if err != nil || !bytes.Equal(encoded, wire) {
				t.Fatal("independent signed envelope byte equality", err)
			}
		})
	}
	cases, err := filepath.Glob(filepath.Join(tlsDir, "negative", "*.cbor"))
	if err != nil || len(cases) != 28 {
		t.Fatal("negative corpus", len(cases), err)
	}
	for _, path := range cases {
		t.Run(filepath.Base(path), func(t *testing.T) {
			wire, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if tlsBound(wire, base, base.start, metadata["ed25519"], metadata["mldsa"]) == nil {
				t.Fatal("negative accepted")
			}
		})
	}
	if _, err := tlsPayload(make([]byte, 2049)); err == nil {
		t.Fatal("payload budget")
	}
	if tlsBound(make([]byte, 5121), base, base.start, metadata["ed25519"], metadata["mldsa"]) == nil {
		t.Fatal("envelope budget")
	}
}
