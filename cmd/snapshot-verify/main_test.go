package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/snapshot"
)

func buildSigned(t *testing.T) (snapshot.Snapshot, ed25519.PublicKey) {
	t.Helper()
	return buildSignedAt(t, 7, time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC))
}

func buildSignedAt(t *testing.T, version uint64, generatedAt time.Time) (snapshot.Snapshot, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := snapshot.NewEd25519Signer("snapshot-verify-test", priv)
	if err != nil {
		t.Fatal(err)
	}
	s, err := snapshot.Build(snapshot.Input{
		Network:        entity.Public,
		Version:        version,
		GeneratedAt:    generatedAt,
		RulesetVersion: "2026.12.1",
	}, signer)
	if err != nil {
		t.Fatal(err)
	}
	return s, pub
}

func writeSnapshot(t *testing.T, s snapshot.Snapshot) string {
	t.Helper()
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "snapshot.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunVerified(t *testing.T) {
	s, pub := buildSigned(t)
	path := writeSnapshot(t, s)

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"-file", path,
		"-public-key", hex.EncodeToString(pub),
		"-key-id", s.KeyID,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit %d, stderr: %s", code, stderr.String())
	}
	if got, want := stdout.String(), "network=public version=7 key_id=snapshot-verify-test\n"; got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
}

func TestRunTamperedSignature(t *testing.T) {
	s, pub := buildSigned(t)
	// Flip a raw signature byte: changing the last base64 character can touch
	// only padding bits, which decodes to the same signature.
	sig, err := base64.StdEncoding.DecodeString(s.Signature)
	if err != nil {
		t.Fatal(err)
	}
	sig[0] ^= 0x01
	s.Signature = base64.StdEncoding.EncodeToString(sig)
	path := writeSnapshot(t, s)

	var stdout, stderr bytes.Buffer
	if code := run([]string{"-file", path, "-public-key", hex.EncodeToString(pub)}, &stdout, &stderr); code != 1 {
		t.Fatalf("exit %d, want 1; stderr: %s", code, stderr.String())
	}
}

func TestRunWrongKey(t *testing.T) {
	s, _ := buildSigned(t)
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := writeSnapshot(t, s)

	var stdout, stderr bytes.Buffer
	if code := run([]string{"-file", path, "-public-key", hex.EncodeToString(other)}, &stdout, &stderr); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
}

func TestRunKeyIDMismatch(t *testing.T) {
	s, pub := buildSigned(t)
	path := writeSnapshot(t, s)

	var stdout, stderr bytes.Buffer
	if code := run([]string{"-file", path, "-public-key", hex.EncodeToString(pub), "-key-id", "some-other-key"}, &stdout, &stderr); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
}

func TestRunOversized(t *testing.T) {
	path := filepath.Join(t.TempDir(), "big.json")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxFileBytes + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()

	var stdout, stderr bytes.Buffer
	if code := run([]string{"-file", path, "-public-key", strings.Repeat("0", 64)}, &stdout, &stderr); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "cap") {
		t.Fatalf("stderr = %q, want a size-cap message", stderr.String())
	}
}

func TestRunUsage(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run(nil, &stdout, &stderr); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
}

func TestSnapshotVerifyCLIExitCodes(t *testing.T) {
	fresh, freshPub := buildSignedAt(t, 7, time.Now().UTC().Truncate(time.Second))
	freshPath := writeSnapshot(t, fresh)
	pubHex := hex.EncodeToString(freshPub)

	badSig, badSigPub := buildSigned(t)
	sig, err := base64.StdEncoding.DecodeString(badSig.Signature)
	if err != nil {
		t.Fatal(err)
	}
	sig[0] ^= 0x01
	badSig.Signature = base64.StdEncoding.EncodeToString(sig)
	badSigPath := writeSnapshot(t, badSig)

	stale, stalePub := buildSignedAt(t, 7, time.Now().UTC().Add(-2*time.Hour).Truncate(time.Second))
	stalePath := writeSnapshot(t, stale)

	malformedPath := filepath.Join(t.TempDir(), "malformed.json")
	if err := os.WriteFile(malformedPath, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		args     []string
		wantCode int
		wantErr  string
	}{
		{
			name:     "valid",
			args:     []string{"-file", freshPath, "-public-key", pubHex, "-key-id", fresh.KeyID, "-network", fresh.Network, "-max-age", "3600"},
			wantCode: 0,
		},
		{
			name:     "bad signature",
			args:     []string{"-file", badSigPath, "-public-key", hex.EncodeToString(badSigPub)},
			wantCode: 1,
			wantErr:  "signature",
		},
		{
			name:     "wrong key_id",
			args:     []string{"-file", freshPath, "-public-key", pubHex, "-key-id", "some-other-key"},
			wantCode: 1,
			wantErr:  "key_id",
		},
		{
			name:     "wrong network",
			args:     []string{"-file", freshPath, "-public-key", pubHex, "-network", "testnet"},
			wantCode: 1,
			wantErr:  "network",
		},
		{
			name:     "stale max-age",
			args:     []string{"-file", stalePath, "-public-key", hex.EncodeToString(stalePub), "-max-age", "3600"},
			wantCode: 1,
			wantErr:  "stale",
		},
		{
			name:     "malformed JSON",
			args:     []string{"-file", malformedPath, "-public-key", pubHex},
			wantCode: 1,
			wantErr:  "malformed",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tc.args, &stdout, &stderr)
			if code != tc.wantCode {
				t.Fatalf("exit %d, want %d; stderr: %s", code, tc.wantCode, stderr.String())
			}
			if tc.wantErr != "" && !strings.Contains(stderr.String(), tc.wantErr) {
				t.Fatalf("stderr = %q, want it to name %q", stderr.String(), tc.wantErr)
			}
		})
	}
}

func TestSnapshotVerifyRejectsRollback(t *testing.T) {
	s, pub := buildSignedAt(t, 5, time.Now().UTC().Truncate(time.Second))
	path := writeSnapshot(t, s)
	pubHex := hex.EncodeToString(pub)

	for _, tc := range []struct {
		name     string
		minVer   string
		wantCode int
	}{
		{name: "older rejected", minVer: "6", wantCode: 1},
		{name: "equal rejected", minVer: "5", wantCode: 1},
		{name: "higher passes", minVer: "4", wantCode: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run([]string{"-file", path, "-public-key", pubHex, "-min-version", tc.minVer}, &stdout, &stderr)
			if code != tc.wantCode {
				t.Fatalf("exit %d, want %d; stderr: %s", code, tc.wantCode, stderr.String())
			}
			if tc.wantCode != 0 && !strings.Contains(stderr.String(), "rollback") {
				t.Fatalf("stderr = %q, want a rollback message", stderr.String())
			}
		})
	}
}
