package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/fetcher"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest"
)

// fakeRPC serves getNetwork with a fixed passphrase.
func fakeRPC(t *testing.T, passphrase string) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     *uint64 `json:"id"`
			Method string  `json:"method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == nil {
			t.Errorf("bad request: %v", err)
			return
		}
		switch req.Method {
		case "getNetwork":
			json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": *req.ID,
				"result": map[string]any{"passphrase": passphrase}})
		default:
			json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": *req.ID,
				"error": map[string]any{"code": -32601, "message": "unsupported"}})
		}
	}))
	t.Cleanup(srv.Close)
	rpcTLS = srv.Client().Transport.(*http.Transport).TLSClientConfig
	t.Cleanup(func() { rpcTLS = nil })
	return srv
}

// stubDeps answers the CLI with fixed I/O, so no socket is opened.
func stubDeps(g getter, c chain) depBuilder {
	return func(context.Context, *options) (deps, error) { return deps{fetch: g, chain: c}, nil }
}

func runCLI(t *testing.T, args []string, mk depBuilder) (int, document, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := execute(context.Background(), args, &stdout, &stderr, mk)
	out := stdout.String()
	var d document
	if out != "" {
		if err := json.Unmarshal([]byte(out), &d); err != nil {
			t.Fatalf("stdout is not JSON: %v\n%s", err, out)
		}
	}
	if strings.Contains(strings.ToLower(out), "safe") {
		t.Fatalf("document contains a status this command must never print:\n%s", out)
	}
	return code, d, out
}

// okGetter serves a minimal conforming file.
// runCLIStdin runs the CLI with an explicit stdin body, for the `-` input path.
func runCLIStdin(t *testing.T, args []string, stdin string, mk depBuilder) (int, document, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := executeWithStdin(context.Background(), args, strings.NewReader(stdin), &stdout, &stderr, mk)
	out := stdout.String()
	var d document
	if out != "" {
		if err := json.Unmarshal([]byte(out), &d); err != nil {
			t.Fatalf("stdout is not JSON: %v\n%s", err, out)
		}
	}
	if strings.Contains(strings.ToLower(out), "safe") {
		t.Fatalf("document contains a status this command must never print:\n%s", out)
	}
	return code, d, out
}

func TestTomlLintStdin(t *testing.T) {
	c := &fakeChain{domains: map[string]string{issuer: "example.com"}}

	t.Run("reads body and lints it", func(t *testing.T) {
		code, d, out := runCLIStdin(t, []string{"-domain", "example.com", "-reference", writeRef(t, "example.com"), "-"}, goodTOML, stubDeps(okGetter(), c))
		// Header checks cannot run on stdin, so a clean body is partial.
		if code != exitPartial || d.Status != statusPartial {
			t.Fatalf("exit = %d, status = %s, document = %s", code, d.Status, out)
		}
		if d.Fetch != nil {
			t.Fatalf("fetch reported for stdin: %+v", d.Fetch)
		}
		if got := docCheck(t, d, checkSize); got.Result != resultOK || got.Facts["bytes"] == "" {
			t.Fatalf("size = %+v", got)
		}
		if got := docCheck(t, d, checkParse); got.Result != resultOK {
			t.Fatalf("parse = %+v", got)
		}
		if len(d.Currencies) != 1 {
			t.Fatalf("currencies = %+v", d.Currencies)
		}
		if !hasGap(d, checkFetch, reasonStdinInput) || !hasGap(d, checkCORS, reasonStdinInput) {
			t.Fatalf("gaps = %+v", d.Coverage.NotChecked)
		}
	})

	t.Run("domain is optional", func(t *testing.T) {
		code, d, out := runCLIStdin(t, []string{"-"}, goodTOML, stubDeps(okGetter(), nil))
		if code != exitPartial || d.Domain != "" || d.URL != "" {
			t.Fatalf("exit = %d, domain = %q, url = %q, document = %s", code, d.Domain, d.URL, out)
		}
		if got := docCheck(t, d, checkParse); got.Result != resultOK {
			t.Fatalf("parse = %+v", got)
		}
		if !hasGap(d, checkLookalike, reasonNoDomain) {
			t.Fatalf("gaps = %+v", d.Coverage.NotChecked)
		}
	})

	t.Run("oversized stdin fails cleanly", func(t *testing.T) {
		code, d, out := runCLIStdin(t, []string{"-"}, strings.Repeat("a", fetcher.MaxBodyBytes+1), stubDeps(okGetter(), nil))
		if code != exitUnanalyzable || d.Status != statusUnanalyzable {
			t.Fatalf("exit = %d, status = %s, document = %s", code, d.Status, out)
		}
		got := docCheck(t, d, checkSize)
		if got.Result != resultUnanalyz || got.Facts["reason"] != reasonTooLarge {
			t.Fatalf("size = %+v", got)
		}
		if len(d.Checks) > 1 {
			t.Fatalf("oversized body was parsed: %+v", d.Checks)
		}
	})

	t.Run("parse failure is unanalyzable", func(t *testing.T) {
		code, d, _ := runCLIStdin(t, []string{"-"}, "not a stellar.toml", stubDeps(okGetter(), nil))
		if code != exitUnanalyzable || d.Status != statusUnanalyzable {
			t.Fatalf("exit = %d, status = %s", code, d.Status)
		}
		if got := docCheck(t, d, checkParse); got.Facts["reason"] != "syntax" {
			t.Fatalf("parse = %+v", got)
		}
	})
}

func okGetter() stubGetter {
	return stubGetter{res: fetcher.Result{
		FinalURL: "https://example.com/.well-known/stellar.toml",
		Status:   http.StatusOK,
		Header: http.Header{
			"Content-Type":                {"text/plain"},
			"Access-Control-Allow-Origin": {"*"},
		},
		Body: []byte(goodTOML),
	}}
}

func TestExecuteCleanRunExitsZero(t *testing.T) {
	ref := filepath.Join(t.TempDir(), "ref.txt")
	if err := os.WriteFile(ref, []byte("# reference domains\nexample.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &fakeChain{domains: map[string]string{issuer: "example.com"}}
	code, d, out := runCLI(t, []string{"-domain", "example.com", "-reference", ref}, stubDeps(okGetter(), c))
	if code != exitNoIssues {
		t.Fatalf("exit = %d, document = %s", code, out)
	}
	if d.Schema != schemaID || d.Status != statusNoIssues {
		t.Fatalf("document = %s", out)
	}
	if d.AsOf == "" {
		t.Fatalf("as_of is empty: %s", out)
	}
	if len(d.Coverage.Checks) == 0 || len(d.Coverage.NotChecked) != 0 {
		t.Fatalf("coverage = %+v", d.Coverage)
	}
	// Without a chain the issuer cross-check becomes a gap and the run is
	// partial; TestExecutePartialExitThree covers that.
}

func TestExecuteFindingsExitOne(t *testing.T) {
	g := okGetter()
	g.res.Header.Set("Access-Control-Allow-Origin", "https://example.com")
	code, d, _ := runCLI(t, []string{"-domain", "example.com", "-reference", writeRef(t, "example.com")}, stubDeps(g, nil))
	if code != exitFindings || d.Status != statusFindings {
		t.Fatalf("exit = %d, status = %s", code, d.Status)
	}
}

func TestExecutePartialExitThree(t *testing.T) {
	code, d, _ := runCLI(t, []string{"-domain", "example.com"}, stubDeps(okGetter(), nil))
	if code != exitPartial || d.Status != statusPartial {
		t.Fatalf("exit = %d, status = %s", code, d.Status)
	}
	if !hasGap(d, checkLookalike, reasonNoReference) || !hasGap(d, checkHomeDomain, reasonNoRPC) {
		t.Fatalf("gaps = %+v", d.Coverage.NotChecked)
	}
}

func TestExecuteUnanalyzableExitFour(t *testing.T) {
	g := stubGetter{err: errors.New("dial tcp: connection refused")}
	code, d, _ := runCLI(t, []string{"-domain", "example.com"}, stubDeps(g, nil))
	if code != exitUnanalyzable || d.Status != statusUnanalyzable {
		t.Fatalf("exit = %d, status = %s", code, d.Status)
	}
}

func TestExecuteConfigErrorExitFive(t *testing.T) {
	mk := func(context.Context, *options) (deps, error) {
		return deps{}, &configError{code: "rpc_network_mismatch"}
	}
	code, d, _ := runCLI(t, []string{"-domain", "example.com"}, mk)
	if code != exitConfig || d.Error == nil || d.Error.Code != "rpc_network_mismatch" {
		t.Fatalf("exit = %d, document = %+v", code, d)
	}
}

func TestExecuteUsageErrors(t *testing.T) {
	cases := map[string]struct {
		args []string
		code string
	}{
		"missing domain":   {nil, "usage"},
		"bad network":      {[]string{"-domain", "example.com", "-network", "mainnet"}, "usage"},
		"domain with path": {[]string{"-domain", "https://example.com/x"}, "invalid_domain"},
		"positional args":  {[]string{"-domain", "example.com", "extra"}, "usage"},
		"bad as-of":        {[]string{"-domain", "example.com", "-as-of", "yesterday"}, "usage"},
		"zero timeout":     {[]string{"-domain", "example.com", "-timeout", "0s"}, "usage"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			code, d, _ := runCLI(t, c.args, stubDeps(okGetter(), nil))
			if code != exitUsage {
				t.Fatalf("exit = %d", code)
			}
			if d.Error == nil || d.Error.Code != c.code {
				t.Fatalf("error = %+v", d.Error)
			}
		})
	}
}

// A secret seed is refused from every input path and never echoed.
func TestExecuteRefusesSecretSeed(t *testing.T) {
	secret := seed()
	t.Run("in domain", func(t *testing.T) {
		code, _, out := runCLI(t, []string{"-domain", secret}, stubDeps(okGetter(), nil))
		if code != exitUsage || strings.Contains(out, secret) {
			t.Fatalf("exit = %d, output leaked the seed", code)
		}
	})
	t.Run("in reference file", func(t *testing.T) {
		ref := writeRef(t, secret)
		code, _, out := runCLI(t, []string{"-domain", "example.com", "-reference", ref}, stubDeps(okGetter(), nil))
		if code != exitUsage || strings.Contains(out, secret) {
			t.Fatalf("exit = %d, output leaked the seed", code)
		}
	})
	t.Run("in body", func(t *testing.T) {
		g := okGetter()
		g.res.Body = []byte("VERSION = \"2.0.0\" # " + secret + "\n")
		code, _, out := runCLI(t, []string{"-domain", "example.com", "-reference", writeRef(t, "example.com")}, stubDeps(g, nil))
		if code != exitFindings || strings.Contains(out, secret) {
			t.Fatalf("exit = %d, output leaked the seed", code)
		}
	})
}

func TestExecuteReferenceFileErrors(t *testing.T) {
	cases := map[string]struct {
		body string
		code string
	}{
		"not a domain": {"ok.example\nhttps://example.com/path\n", "invalid_reference_file"},
		"empty file":   {"\n# nothing\n", ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			code, d, _ := runCLI(t, []string{"-domain", "example.com", "-reference", writeRef(t, c.body)}, stubDeps(okGetter(), nil))
			if c.code == "" {
				// An empty list is "no reference given": a coverage gap.
				if !hasGap(d, checkLookalike, reasonNoReference) {
					t.Fatalf("gaps = %+v", d.Coverage.NotChecked)
				}
				return
			}
			if code != exitUsage || d.Error == nil || d.Error.Code != c.code {
				t.Fatalf("exit = %d, document = %+v", code, d)
			}
		})
	}
	t.Run("missing file", func(t *testing.T) {
		code, d, _ := runCLI(t, []string{"-domain", "example.com", "-reference", filepath.Join(t.TempDir(), "nope")}, stubDeps(okGetter(), nil))
		if code != exitUsage || d.Error == nil || d.Error.Code != "unreadable_reference_file" {
			t.Fatalf("exit = %d, document = %+v", code, d)
		}
	})
}

func TestExecuteCompactJSON(t *testing.T) {
	_, _, out := runCLI(t, []string{"-domain", "example.com", "-json", "-reference", writeRef(t, "example.com")}, stubDeps(okGetter(), nil))
	if strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
		t.Fatalf("compact output is not one line: %q", out)
	}
}

func TestExecuteRecordsAsOf(t *testing.T) {
	_, d, _ := runCLI(t, []string{"-domain", "example.com", "-reference", writeRef(t, "example.com"),
		"-as-of", "2026-12-03T12:00:00Z"}, stubDeps(okGetter(), nil))
	if d.AsOf != "2026-12-03T12:00:00Z" {
		t.Fatalf("as_of = %q", d.AsOf)
	}
	if d.Network != "public" {
		t.Fatalf("network = %q", d.Network)
	}
}

func TestBuildDepsRejectsNonHTTPSRPC(t *testing.T) {
	_, err := buildDeps(context.Background(), &options{network: "public", rpcURL: "http://rpc.example.com", timeout: time.Second})
	var ce *configError
	if !errors.As(err, &ce) || ce.code != "invalid_rpc_endpoint" {
		t.Fatalf("err = %v", err)
	}
}

func TestBuildDepsChecksRPCNetwork(t *testing.T) {
	srv := fakeRPC(t, ingest.TestnetPassphrase)
	_, err := buildDeps(context.Background(), &options{network: "public", rpcURL: srv.URL, timeout: 5 * time.Second})
	var ce *configError
	if !errors.As(err, &ce) || ce.code != "rpc_network_mismatch" {
		t.Fatalf("err = %v", err)
	}
}

func TestBuildDepsMatchingRPCNetwork(t *testing.T) {
	srv := fakeRPC(t, ingest.PublicPassphrase)
	d, err := buildDeps(context.Background(), &options{network: "public", rpcURL: srv.URL, timeout: 5 * time.Second})
	if err != nil || d.chain == nil {
		t.Fatalf("deps = %+v, err = %v", d, err)
	}
}

// An unreachable endpoint is not a configuration error: the cross-check is a
// coverage gap (partial), never a clean result.
func TestBuildDepsUnreachableRPC(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	rpcTLS = srv.Client().Transport.(*http.Transport).TLSClientConfig
	defer func() { rpcTLS = nil }()
	d, err := buildDeps(context.Background(), &options{network: "public", rpcURL: srv.URL, timeout: 2 * time.Second})
	if err != nil || d.chain != nil || d.fetch == nil {
		t.Fatalf("deps = %+v, err = %v", d, err)
	}
}

func writeRef(t *testing.T, lines ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "reference.txt")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestTomlLintJSONOutput pins the CI contract from #243: --json emits
// deterministic JSON with top-level status, findings[] and not_checked[],
// never the forbidden word, and a non-zero exit code when errors are found.
func TestTomlLintJSONOutput(t *testing.T) {
	g := okGetter()
	g.res.Header.Set("Access-Control-Allow-Origin", "https://example.com")
	args := []string{"-domain", "example.com", "--json", "-as-of", "2026-12-03T12:00:00Z",
		"-reference", writeRef(t, "example.com")}

	code, d, out := runCLI(t, args, stubDeps(g, nil))
	if code == 0 {
		t.Fatalf("exit = 0 with findings present, document = %s", out)
	}
	if d.Status != statusFindings {
		t.Fatalf("status = %s, document = %s", d.Status, out)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"status", "findings", "not_checked"} {
		if _, ok := raw[key]; !ok {
			t.Fatalf("top-level %q missing: %s", key, out)
		}
	}
	if len(d.Findings) == 0 {
		t.Fatalf("findings empty with a CORS finding present: %s", out)
	}
	for _, f := range d.Findings {
		if f.Result != resultFinding {
			t.Fatalf("findings contains a non-finding: %+v", f)
		}
	}
	if d.NotChecked == nil {
		t.Fatalf("not_checked is null, want an array: %s", out)
	}
	if strings.Contains(strings.ToLower(out), "safe") {
		t.Fatalf("document contains the forbidden word:\n%s", out)
	}

	// Deterministic: the same input and as_of give byte-identical output.
	_, _, again := runCLI(t, args, stubDeps(g, nil))
	if again != out {
		t.Fatalf("output not deterministic:\n%s\nvs\n%s", out, again)
	}

	// Clean run: findings is an empty array, never null, and exit is zero
	// only when nothing was left unchecked.
	c := &fakeChain{domains: map[string]string{issuer: "example.com"}}
	code, d, out = runCLI(t, []string{"-domain", "example.com", "--json",
		"-as-of", "2026-12-03T12:00:00Z", "-reference", writeRef(t, "example.com")},
		stubDeps(okGetter(), c))
	if code != exitNoIssues || d.Status != statusNoIssues {
		t.Fatalf("clean run exit = %d, status = %s, document = %s", code, d.Status, out)
	}
	if !strings.Contains(out, `"findings":[]`) || !strings.Contains(out, `"not_checked":[]`) {
		t.Fatalf("clean run findings/not_checked must be empty arrays: %s", out)
	}
}
