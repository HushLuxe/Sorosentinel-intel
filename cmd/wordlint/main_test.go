package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// buildWordlint compiles the command once per test binary run.
func buildWordlint(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "wordlint")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", bin, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build wordlint: %v\n%s", err, out)
	}
	return bin
}

// runWordlint runs the built binary and returns combined output and exit code.
func runWordlint(t *testing.T, bin string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	out := stdout.String() + stderr.String()
	if err == nil {
		return out, 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return out, exitErr.ExitCode()
	}
	t.Fatalf("run wordlint: %v", err)
	return out, -1
}

// writeRegistry writes a minimal valid wording registry under dir. The
// template text is safe unless blocked is set, in which case it contains a
// blocklisted term.
func writeRegistry(t *testing.T, dir string, blocked bool) {
	t.Helper()
	write := func(rel, body string) {
		t.Helper()
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	write("blocklist.yaml", "terms:\n  - scam\n")
	write("attribution/standard_v1.yaml", `id: standard_v1
status: draft
text: >-
  Method: {method}, ruleset {ruleset_version}. Observed {as_of}.
  This is an indicator, not a determination of intent or wrongdoing.
  Methodology: {methodology_url}. Request a review: {review_url}.
`)
	text := "This asset uses the same code as {known_asset} but a different issuer account. Observed {as_of}."
	if blocked {
		text = "This asset is a scam. Observed {as_of}."
	}
	write("templates/en/asset.lookalike.v1.yaml", `id: asset.lookalike.v1
applies_to:
  entity_type: asset
signal_levels: [caution]
text: "`+text+`"
slots:
  known_asset: asset_key
attribution: standard_v1
status: draft
`)
}

func TestWordlintCleanRegistryExitsZero(t *testing.T) {
	dir := t.TempDir()
	writeRegistry(t, dir, false)
	out, code := runWordlint(t, buildWordlint(t), "-dir", dir)
	if code != 0 {
		t.Fatalf("wordlint on a clean registry exited %d; output: %s", code, out)
	}
	if !strings.Contains(out, "wordlint: ok") {
		t.Fatalf("expected 'wordlint: ok' in output, got: %s", out)
	}
}

func TestWordlintBlockedTermFailsWithLineNumber(t *testing.T) {
	dir := t.TempDir()
	writeRegistry(t, dir, true)
	docs := filepath.Join(dir, "docs")
	if err := os.MkdirAll(docs, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(docs, "sample.md"), []byte("Title\nThis is a scam.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, code := runWordlint(t, buildWordlint(t), "-dir", dir, "-docs", docs)
	if code == 0 {
		t.Fatalf("wordlint on a blocked registry exited 0; output: %s", out)
	}
	if !strings.Contains(out, "blocked terms: scam") {
		t.Fatalf("expected 'blocked terms: scam' in output, got: %s", out)
	}
	if !strings.Contains(out, "sample.md:2:") {
		t.Fatalf("expected blocked term reported at sample.md:2, got: %s", out)
	}
}

func TestWordlintMissingPathFails(t *testing.T) {
	out, code := runWordlint(t, buildWordlint(t), "-dir", filepath.Join(t.TempDir(), "does-not-exist"))
	if code == 0 {
		t.Fatalf("wordlint on a missing -dir exited 0; output: %s", out)
	}
	if !strings.Contains(out, "wordlint:") {
		t.Fatalf("expected 'wordlint:' error message, got: %s", out)
	}
}
