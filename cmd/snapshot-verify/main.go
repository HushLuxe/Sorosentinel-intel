// Command snapshot-verify checks a signed snapshot file against a pinned
// Ed25519 public key and prints its network, version and key id.
//
// It exists for scripts/publish-snapshot.sh, which must never upload bytes that
// did not verify, and for operators checking a downloaded file by hand:
//
//	go run ./cmd/snapshot-verify -file snapshot-public-latest.json -public-key <64 hex>
//
// Exit codes: 0 verified, 1 any structural or signature failure, 2 usage.
package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/snapshot"
)

// maxFileBytes matches Guard's MAX_SNAPSHOT_BYTES: a client refuses anything
// larger before parsing, so an operator should too.
var maxFileBytes int64 = 40 << 20

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("snapshot-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("file", "", "signed snapshot JSON file to verify (required)")
	pubHex := fs.String("public-key", "", "pinned Ed25519 public key, 32 bytes as 64 hex characters (required)")
	wantKeyID := fs.String("key-id", "", "when set, also require this exact key_id")
	wantNetwork := fs.String("network", "", "when set, also require this exact network")
	maxAge := fs.Int64("max-age", 0, "when > 0, reject snapshots whose generated_at is older than this many seconds")
	minVersion := fs.Uint64("min-version", 0, "reject snapshots with version <= this value")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *path == "" || *pubHex == "" || *maxAge < 0 {
		fmt.Fprintln(stderr, "usage: snapshot-verify -file <snapshot.json> -public-key <64 hex> [-key-id <id>] [-network <network>] [-max-age <seconds>] [-min-version <n>]")
		return 2
	}
	s, err := verifyFile(*path, *pubHex, *wantKeyID, *wantNetwork, *maxAge, *minVersion)
	if err != nil {
		fmt.Fprintf(stderr, "snapshot-verify: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "network=%s version=%d key_id=%s\n", s.Network, s.Version, s.KeyID)
	return 0
}

func verifyFile(path, pubHex, wantKeyID, wantNetwork string, maxAge int64, minVersion uint64) (snapshot.Snapshot, error) {
	var s snapshot.Snapshot
	info, err := os.Stat(path)
	if err != nil {
		return s, err
	}
	if info.Size() > maxFileBytes {
		return s, fmt.Errorf("%s is %d bytes, over the %d-byte cap", path, info.Size(), maxFileBytes)
	}
	pub, err := hex.DecodeString(strings.TrimSpace(pubHex))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return s, errors.New("public key must be 64 hex characters")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		return s, fmt.Errorf("malformed snapshot JSON: %w", err)
	}
	if err := snapshot.Verify(s, ed25519.PublicKey(pub)); err != nil {
		return s, err
	}
	if wantKeyID != "" && s.KeyID != wantKeyID {
		return s, fmt.Errorf("key_id is %q, expected %q", s.KeyID, wantKeyID)
	}
	if wantNetwork != "" && s.Network != wantNetwork {
		return s, fmt.Errorf("network is %q, expected %q", s.Network, wantNetwork)
	}
	if s.Version <= minVersion {
		return s, fmt.Errorf("version %d is not greater than min-version %d (rollback rejected)", s.Version, minVersion)
	}
	if maxAge > 0 {
		gen, err := time.Parse(time.RFC3339, s.GeneratedAt)
		if err != nil {
			return s, fmt.Errorf("invalid generated_at %q: %w", s.GeneratedAt, err)
		}
		if age := time.Since(gen); age > time.Duration(maxAge)*time.Second {
			return s, fmt.Errorf("stale snapshot: generated_at %s is older than max-age %ds", s.GeneratedAt, maxAge)
		}
	}
	return s, nil
}
