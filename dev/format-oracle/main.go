// Independent C2SP signature oracle. All seeds here are public test fixtures.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/mod/sumdb/note"
)

type witness struct {
	Name           string `json:"name"`
	VerifierKey    string `json:"verifier_key"`
	ExpectedOrigin string `json:"expected_origin"`
	Note           string `json:"note"`
	LogID          string `json:"log_id"`
	RootHash       string `json:"root_hash"`
	TreeSize       uint64 `json:"tree_size"`
	WantGoNote     bool   `json:"want_go_note"`
	WantPin        bool   `json:"want_pin"`
	WantCheckpoint bool   `json:"want_checkpoint"`
}

func key(name string, seedByte byte) (note.Signer, note.Verifier, string) {
	seed := bytes.Repeat([]byte{seedByte}, ed25519.SeedSize)
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	vk, err := note.NewEd25519VerifierKey(name, pub)
	must(err)
	v, err := note.NewVerifier(vk)
	must(err)
	sk := fmt.Sprintf("PRIVATE+KEY+%s+%08x+%s", name, v.KeyHash(), base64.StdEncoding.EncodeToString(append([]byte{1}, seed...)))
	s, err := note.NewSigner(sk)
	must(err)
	return s, v, vk
}
func signed(text string, signers ...note.Signer) string {
	out, err := note.Sign(&note.Note{Text: text}, signers...)
	must(err)
	return string(out)
}
func fullID(vkey string) string {
	parts := strings.SplitN(vkey, "+", 3)
	raw, err := base64.StdEncoding.DecodeString(parts[2])
	must(err)
	h := sha256.Sum256(append(append([]byte(parts[0]), '\n'), raw...))
	return hex.EncodeToString(h[:])
}
func generate(dir string) {
	origin := "checkpoints.example/log"
	signer, _, vkey := key("checkpoints.example/key", 0)
	// Deliberately exercise '+' inside base64; only the first two '+' delimit fields.
	for i := 0; i < 256; i++ {
		signer, _, vkey = key("checkpoints.example/key", byte(i))
		if strings.Contains(strings.SplitN(vkey, "+", 3)[2], "+") {
			break
		}
	}
	if !strings.Contains(strings.SplitN(vkey, "+", 3)[2], "+") {
		panic("fixture must contain base64 plus")
	}
	root := bytes.Repeat([]byte{0x43}, 32)
	root64 := base64.StdEncoding.EncodeToString(root)
	text := fmt.Sprintf("%s\n7\n%s\n", origin, root64)
	valid := signed(text, signer)
	fixtures := []witness{}
	add := func(name, n string, goOK, checkpointOK bool) {
		fixtures = append(fixtures, witness{name, vkey, origin, n, fullID(vkey), hex.EncodeToString(root), 7, goOK, true, checkpointOK})
	}
	add("single-base64-plus-key", valid, true, true)
	add("opaque-signed-extensions", signed(text+"Timestamp: 999999999999999999\nignored=true\n", signer), true, true)
	add("max-extensions", signed(text+strings.Repeat("x\n", 32), signer), true, true)
	add("too-many-extensions", signed(text+strings.Repeat("x\n", 33), signer), true, false)
	add("line-at-limit", signed(text+strings.Repeat("x", 4096)+"\n", signer), true, true)
	add("line-over-limit", signed(text+strings.Repeat("x", 4097)+"\n", signer), true, false)
	signers := []note.Signer{signer}
	for i := 0; i < 15; i++ {
		s, _, _ := key(fmt.Sprintf("witness.example/%d", i), byte(i+1))
		signers = append(signers, s)
	}
	add("sixteen-signatures", signed(text, signers...), true, true)
	for i := 15; i < 100; i++ {
		s, _, _ := key(fmt.Sprintf("witness.example/%d", i), byte(i+1))
		signers = append(signers, s)
	}
	add("hundred-signatures", signed(text, signers[:100]...), true, true)
	add("too-many-signatures", signed(text, signers...), false, false)
	add("changed-signed-size", strings.Replace(valid, "\n7\n", "\n8\n", 1), false, false)
	add("wrong-expected-origin", signed(strings.Replace(text, origin, "other.example/log", 1), signer), true, false)
	add("unknown-signer-name", strings.Replace(valid, "— checkpoints.example/key ", "— other.example/key ", 1), false, false)
	firstLine := strings.Split(strings.SplitN(valid, "\n\n", 2)[1], "\n")[0]
	add("duplicate-known-signer", valid+firstLine+"\n", true, false)
	other, _, _ := key("witness.example/other", 0x75)
	multi := signed(text, signer, other)
	unknownLine := strings.Split(strings.SplitN(multi, "\n\n", 2)[1], "\n")[1]
	add("duplicate-unknown-signer", multi+unknownLine+"\n", true, false)
	add("missing-final-newline", strings.TrimSuffix(valid, "\n"), false, false)
	add("trailing-garbage", valid+"garbage\n", false, false)
	add("leading-zero-size", signed(strings.Replace(text, "\n7\n", "\n07\n", 1), signer), true, false)
	add("wrong-root-length", signed(fmt.Sprintf("%s\n7\n%s\n", origin, base64.StdEncoding.EncodeToString(root[:31])), signer), true, false)
	add("noncanonical-root-base64", signed(strings.Replace(text, root64, strings.TrimRight(root64, "="), 1), signer), true, false)
	add("empty-extension-line", signed(text+"\nextra\n", signer), true, false)
	// Use another full key but spoof the trusted key's four-byte hint.
	// The signature oracle must still verify with the full pinned public key.
	different, _, _ := key(signer.Name(), 0xee)
	add("same-name-different-key-id", signed(text, signer, different), true, true)
	spoof := signed(text, different)
	parts := strings.Split(firstLine, " ")
	trustedSig, err := base64.StdEncoding.DecodeString(parts[2])
	must(err)
	spoofParts := strings.Split(strings.TrimSpace(strings.SplitN(spoof, "\n\n", 2)[1]), " ")
	raw, err := base64.StdEncoding.DecodeString(spoofParts[2])
	must(err)
	copy(raw[:4], trustedSig[:4])
	add("spoofed-hint-wrong-key", text+"\n— "+signer.Name()+" "+base64.StdEncoding.EncodeToString(raw)+"\n", false, false)
	binary.BigEndian.PutUint32(trustedSig[:4], binary.BigEndian.Uint32(trustedSig[:4])^1)
	add("unknown-key-id", text+"\n— "+signer.Name()+" "+base64.StdEncoding.EncodeToString(trustedSig)+"\n", false, false)
	upper := fixtures[0]
	upper.Name = "noncanonical-verifier-hint"
	p := strings.SplitN(vkey, "+", 3)
	p[1] = strings.ToUpper(p[1])
	upper.VerifierKey = strings.Join(p, "+")
	upper.WantPin = false
	upper.WantCheckpoint = false
	fixtures = append(fixtures, upper)
	oversized := fixtures[0]
	oversized.Name = "oversize-verifier-key"
	oversized.VerifierKey = strings.Repeat("x", 4097)
	oversized.WantGoNote = false
	oversized.WantPin = false
	oversized.WantCheckpoint = false
	fixtures = append(fixtures, oversized)
	for _, size := range []int{255, 256} {
		s, _, vk := key(strings.Repeat("n", size), 0x71)
		fixtures = append(fixtures, witness{fmt.Sprintf("key-name-%d", size), vk, origin, signed(text, s), fullID(vk), hex.EncodeToString(root), 7, true, size == 255, size == 255})
	}
	long, _, _ := key(strings.Repeat("n", 256), 0x71)
	add("unknown-key-name-over-limit", signed(text, signer, long), true, false)

	check(fixtures)
	must(os.MkdirAll(dir, 0755))
	out, err := json.MarshalIndent(fixtures, "", "  ")
	must(err)
	must(os.WriteFile(filepath.Join(dir, "go-witnesses.json"), append(out, '\n'), 0644))
	fmt.Printf("Generated %d independent Go witnesses\n", len(fixtures))
}
func check(fixtures []witness) {
	for _, f := range fixtures {
		verifier, err := note.NewVerifier(f.VerifierKey)
		good := false
		if err == nil {
			_, err = note.Open([]byte(f.Note), note.VerifierList(verifier))
			good = err == nil
		}
		if f.WantPin && fullID(f.VerifierKey) != f.LogID {
			panic(fmt.Sprintf("%s: full log ID differs", f.Name))
		}
		if good && f.WantCheckpoint {
			n, err := note.Open([]byte(f.Note), note.VerifierList(verifier))
			must(err)
			lines := strings.Split(n.Text, "\n")
			if len(lines) < 4 || lines[0] != f.ExpectedOrigin || lines[1] != fmt.Sprint(f.TreeSize) {
				panic(fmt.Sprintf("%s: checkpoint fields differ", f.Name))
			}
			root, err := base64.StdEncoding.DecodeString(lines[2])
			must(err)
			if hex.EncodeToString(root) != f.RootHash {
				panic("root differs")
			}
		}
		if good != f.WantGoNote {
			panic(fmt.Sprintf("%s: Go note oracle result=%v, expected=%v", f.Name, good, f.WantGoNote))
		}
	}
}
func must(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	if len(os.Args) != 3 {
		panic("usage: format-oracle generate-checkpoints|check-checkpoints|generate-keyfiles|check-keyfiles <directory>")
	}
	switch os.Args[1] {
	case "generate-checkpoints":
		generate(os.Args[2])
	case "check-checkpoints":
		for _, file := range []string{"go-witnesses.json", "rust-witnesses.json"} {
			b, err := os.ReadFile(filepath.Join(os.Args[2], file))
			must(err)
			var fixtures []witness
			must(json.Unmarshal(b, &fixtures))
			check(fixtures)
			fmt.Printf("%s: Go note oracle checked %d witnesses\n", file, len(fixtures))
		}
	case "generate-keyfiles":
		keyfiles(os.Args[2], true)
	case "check-keyfiles":
		keyfiles(os.Args[2], false)
	default:
		panic("unknown command")
	}
}
