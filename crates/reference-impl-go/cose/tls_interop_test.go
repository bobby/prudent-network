package cose

import (
	"bufio"
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const tlsInteropTime = 1_700_000_000

func TestRustNativeTLSInterop(t *testing.T) {
	peer := os.Getenv("PRUDENT_TLS_RUST_PEER")
	if peer == "" {
		t.Skip("set PRUDENT_TLS_RUST_PEER to the check-go-tls-peer example binary")
	}
	serverFixture := readTLSFixture(t, "positive/other-identity.der")
	for _, test := range []struct {
		name      string
		fixture   string
		seed      byte
		group     tls.CurveID
		rejection string
	}{
		{"current", "positive/current.der", 0x66, tls.X25519MLKEM768, ""},
		{"rotated", "positive/rotated.der", 0x67, tls.X25519MLKEM768, ""},
		{"wrong-proof-key", "positive/current.der", 0x67, tls.X25519MLKEM768, "BadSignature"},
		{"cross-network", "negative/cross-network.der", 0x66, tls.X25519MLKEM768, "L15 address mismatch"},
		{"classical-group", "positive/current.der", 0x66, tls.X25519, "NoKxGroupsInCommon"},
		{"missing-client-cert", "", 0, tls.X25519MLKEM768, "peer sent no certificates"},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := &tls.Config{
				MinVersion:       tls.VersionTLS13,
				MaxVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{test.group},
				Time:             func() time.Time { return time.Unix(tlsInteropTime, 0) },
				// The Prudent identity profile replaces public-PKI verification.
				InsecureSkipVerify: true,
				VerifyConnection: func(state tls.ConnectionState) error {
					if len(state.PeerCertificates) != 1 {
						return errors.New("expected a single Prudent peer certificate")
					}
					wire := state.PeerCertificates[0].Raw
					if _, _, _, err := certificateBinding(wire, certGID, tlsInteropTime); err != nil {
						return err
					}
					if !bytes.Equal(wire, serverFixture) {
						return errors.New("unexpected Prudent server identity")
					}
					return nil
				},
			}
			if test.fixture != "" {
				key, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{test.seed}, 32))
				if err != nil {
					t.Fatal(err)
				}
				config.Certificates = []tls.Certificate{{
					Certificate:                  [][]byte{readTLSFixture(t, test.fixture)},
					PrivateKey:                   key,
					SupportedSignatureAlgorithms: []tls.SignatureScheme{tls.MLDSA44},
				}}
			}

			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, peer)
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			waited := false
			defer func() {
				if !waited {
					cancel()
					_ = cmd.Wait()
				}
			}()
			address, err := bufio.NewReader(stdout).ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			host, _, err := net.SplitHostPort(strings.TrimSpace(address))
			if err != nil || host != "127.0.0.1" {
				t.Fatalf("unexpected peer address %q", address)
			}

			dialer := tls.Dialer{Config: config}
			connection, exchangeErr := dialer.DialContext(ctx, "tcp", strings.TrimSpace(address))
			if exchangeErr == nil {
				defer connection.Close()
				deadline, _ := ctx.Deadline()
				if err = connection.SetDeadline(deadline); err != nil {
					t.Fatal(err)
				}
				var remote [32]byte
				_, exchangeErr = io.ReadFull(connection, remote[:])
				if exchangeErr == nil {
					state := connection.(*tls.Conn).ConnectionState()
					if state.Version != tls.VersionTLS13 || state.DidResume || state.CurveID != tls.X25519MLKEM768 {
						t.Fatalf("unexpected TLS version, resumption, or group: %#x %t %#x", state.Version, state.DidResume, state.CurveID)
					}
					local, err := state.ExportKeyingMaterial("EXPORTER-Prudent-interop-test", nil, len(remote))
					if err != nil || !bytes.Equal(remote[:], local) {
						t.Fatalf("TLS exporters disagree: %v", err)
					}
				}
			}
			peerErr := cmd.Wait()
			waited = true
			if test.rejection == "" {
				if peerErr != nil || exchangeErr != nil {
					t.Fatalf("exchange: %v; Rust: %v: %s", exchangeErr, peerErr, &stderr)
				}
			} else if peerErr == nil || exchangeErr == nil || !strings.Contains(stderr.String(), test.rejection) {
				t.Fatalf("expected Rust rejection %q, exchange: %v; Rust: %v: %s", test.rejection, exchangeErr, peerErr, &stderr)
			}
		})
	}
}

func readTLSFixture(t *testing.T, name string) []byte {
	t.Helper()
	wire, err := os.ReadFile(filepath.Join(certDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return wire
}
