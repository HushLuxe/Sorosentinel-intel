// Command toml-lint lints an asset issuer's SEP-1 stellar.toml: it fetches
// https://<domain>/.well-known/stellar.toml through internal/fetcher (the only
// SSRF-safe HTTP path in this repo), checks the SEP-1 requirements that are
// observable from the response and the chain, and prints one structured JSON
// document.
//
// SEP-1 v2.7.0 (checked 2026-12-03 at github.com/stellar/stellar-protocol,
// ecosystem/sep-0001.md) defines the location, the 100KB cap, the
// Access-Control-Allow-Origin header, and the field names used here
// (NETWORK_PASSPHRASE, ACCOUNTS, [[CURRENCIES]] with code, issuer, contract,
// code_template and toml).
//
// Output is structured JSON only, in both modes. AGENTS.md §5 requires every
// user-visible sentence to come from the counsel-approved wording registry;
// there is no template for these observations yet (wording/templates/en/ has
// none for SEP-1 linting), so the renderer has nothing to render and this
// command fails closed: facts and check ids, no prose. Adding a template is a
// separate, counsel-reviewed PR.
//
// Exit codes (BUILD_PLAN_3-10 Part A5): 0 no issues, 1 findings, 2 usage/input,
// 3 partial (a check was not performed), 4 unanalyzable, 5 configuration.
// The word this command must never print is in AGENTS.md §3 invariant 1; the
// statuses below are the only status values.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/fetcher"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest/source/rpc"
)

// schemaID identifies the stable JSON output of this command.
const schemaID = "sorosentinel.toml/1"

// Statuses (ARCHITECTURE §2 invariant 1). These four are the whole set.
const (
	statusFindings     = "findings_present"
	statusNoIssues     = "no_issues_found"
	statusPartial      = "partial"
	statusUnanalyzable = "unanalyzable"
)

// Exit codes.
const (
	exitNoIssues     = 0
	exitFindings     = 1
	exitUsage        = 2
	exitPartial      = 3
	exitUnanalyzable = 4
	exitConfig       = 5
)

const (
	maxTimeout = 60 * time.Second
	minTimeout = time.Second
)

// rpcTLS is set only by tests, so a local TLS server can stand in for an RPC
// endpoint. It mirrors rpc.Config.TLSConfig's "tests only" field.
var rpcTLS *tls.Config

// deps is the I/O surface, built from flags in production and stubbed in tests.
type deps struct {
	fetch getter
	chain chain // nil means no RPC endpoint: the issuer cross-check is skipped
}

// buildDeps constructs the real dependencies. It is the only place in the
// command that opens a socket, and it can be replaced in tests.
type depBuilder func(ctx context.Context, o *options) (deps, error)

// configError marks a failure of the configuration (flag values, endpoint
// network) rather than of the analyzed file.
type configError struct {
	code string
}

func (e *configError) Error() string { return e.code }

type options struct {
	domain    string
	network   entity.Network
	rpcURL    string
	timeout   time.Duration
	asOf      time.Time
	reference string
	compact   bool
	stdin     bool
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(execute(ctx, os.Args[1:], os.Stdout, os.Stderr, buildDeps))
}

// execute parses flags, runs the lint, writes the document and returns the
// exit code. All output goes through stdout/stderr so tests need no terminal.
func execute(ctx context.Context, args []string, stdout, stderr io.Writer, mk depBuilder) int {
	return executeWithStdin(ctx, args, os.Stdin, stdout, stderr, mk)
}

// executeWithStdin is execute with an explicit stdin, so tests can supply the
// body for `toml-lint -` without touching the process stdin.
func executeWithStdin(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, mk depBuilder) int {
	o, err := parseFlags(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitNoIssues
		}
		return writeError(stdout, exitUsage, "usage")
	}

	// Refuse a seed before anything else: the domain is echoed in the document
	// and must never carry one through. The domain is optional with stdin.
	if o.domain != "" {
		if containsSecretSeed(o.domain) {
			return writeError(stdout, exitUsage, "secret_key_in_input")
		}
		domain, err := entity.NormalizeKey(entity.Domain, o.domain)
		if err != nil {
			return writeError(stdout, exitUsage, "invalid_domain")
		}
		o.domain = domain
	}

	var body []byte
	if o.stdin {
		var rerr error
		// Same cap as a fetched body; one extra byte detects an oversized
		// input without reading it all into memory.
		body, rerr = io.ReadAll(io.LimitReader(stdin, fetcher.MaxBodyBytes+1))
		if rerr != nil {
			return writeError(stdout, exitUsage, "unreadable_stdin")
		}
	}

	var reference []string
	if o.reference != "" {
		// The path is operator input from argv, like any other -flag path in
		// this repo; it is never built from the analyzed domain or the file.
		body, err := os.ReadFile(o.reference)
		if err != nil {
			return writeError(stdout, exitUsage, "unreadable_reference_file")
		}
		if containsSecretSeed(string(body)) {
			return writeError(stdout, exitUsage, "secret_key_in_input")
		}
		var rerr error
		if reference, rerr = referenceList(body); rerr != nil {
			return writeError(stdout, exitUsage, "invalid_reference_file")
		}
	}

	d, err := mk(ctx, o)
	if err != nil {
		var ce *configError
		if errors.As(err, &ce) {
			return writeError(stdout, exitConfig, ce.code)
		}
		return writeError(stdout, exitConfig, "dependency_setup")
	}

	asOf := o.asOf
	if asOf.IsZero() {
		// The wall clock is read once, here, and then passed in: the analysis
		// itself never reads it, so the same inputs and as_of give the same
		// document.
		asOf = time.Now().UTC()
	}
	in := input{
		Domain:     o.domain,
		Network:    o.network,
		AsOf:       asOf,
		Passphrase: passphrase(o.network),
		Reference:  reference,
	}
	actx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	var doc document
	if o.stdin {
		doc = analyzeStdin(actx, in, body, d.chain)
	} else {
		doc = analyze(actx, in, d.fetch, d.chain)
	}
	if err := write(stdout, doc, o.compact); err != nil {
		return exitUsage
	}
	return exitCode(doc)
}

// exitCode maps the document status to the exit code contract.
func exitCode(d document) int {
	switch d.Status {
	case statusFindings:
		return exitFindings
	case statusPartial:
		return exitPartial
	case statusUnanalyzable:
		return exitUnanalyzable
	case statusNoIssues:
		return exitNoIssues
	}
	return exitUnanalyzable
}

func passphrase(n entity.Network) string {
	if n == entity.Testnet {
		return ingest.TestnetPassphrase
	}
	return ingest.PublicPassphrase
}

func parseFlags(args []string, stderr io.Writer) (*options, error) {
	o := &options{network: entity.Public, timeout: fetcher.Timeout}
	fs := flag.NewFlagSet("toml-lint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.domain, "domain", "", "issuer domain to lint (the file is read at https://<domain>/.well-known/stellar.toml; optional with -)")
	fs.StringVar((*string)(&o.network), "network", string(entity.Public), "network the issuer publishes for: public or testnet")
	fs.StringVar(&o.rpcURL, "rpc", "", "Stellar RPC endpoint (https only) for the issuer home_domain cross-check; empty skips it")
	fs.DurationVar(&o.timeout, "timeout", fetcher.Timeout, "cap on the whole run, including fetch and RPC calls")
	fs.StringVar(&o.reference, "reference", "", "file of reference domains (one per line) for the look-alike check; empty means not checked")
	fs.BoolVar(&o.compact, "json", false, "print the document as one JSON line instead of indented JSON")
	asOf := fs.String("as-of", "", "RFC3339 instant recorded as as_of (default: now, read once)")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: toml-lint -domain DOMAIN [-network public|testnet] [-rpc URL] [-reference FILE] [-timeout D] [-as-of RFC3339] [-json]")
		fmt.Fprintln(fs.Output(), "       toml-lint [-domain DOMAIN] [flags] -    read stellar.toml from stdin")
		fmt.Fprintln(fs.Output(), "Lints https://DOMAIN/.well-known/stellar.toml against SEP-1. Output is a JSON document; see AGENTS.md §5 for why there is no prose.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	switch {
	case fs.NArg() == 0:
	case fs.NArg() == 1 && fs.Arg(0) == "-":
		o.stdin = true
	default:
		return nil, errors.New("unexpected positional arguments")
	}
	switch o.network {
	case entity.Public, entity.Testnet:
	default:
		return nil, errors.New("network must be public or testnet")
	}
	switch {
	case o.domain == "" && !o.stdin:
		return nil, errors.New("-domain is required")
	case o.timeout < minTimeout || o.timeout > maxTimeout:
		return nil, fmt.Errorf("-timeout must be within %s..%s", minTimeout, maxTimeout)
	}
	if *asOf != "" {
		t, err := time.Parse(time.RFC3339, *asOf)
		if err != nil {
			return nil, errors.New("-as-of must be RFC3339")
		}
		o.asOf = t
	}
	if o.rpcURL != "" {
		u, err := url.Parse(o.rpcURL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return nil, errors.New("-rpc must be a plain https URL")
		}
	}
	return o, nil
}

// buildDeps is the production depBuilder: the isolated fetcher plus, when
// asked, the Stellar RPC client. The RPC endpoint is trusted configuration,
// but its network is verified against -network before it is used.
func buildDeps(ctx context.Context, o *options) (deps, error) {
	d := deps{fetch: fetcher.New(fetcher.WithRedirectAllow(sameSite))}
	if o.rpcURL == "" {
		return d, nil
	}
	cl, err := rpc.New(rpc.Config{URL: o.rpcURL, Timeout: o.timeout, TLSConfig: rpcTLS})
	if err != nil {
		return deps{}, &configError{code: "invalid_rpc_endpoint"}
	}
	got, err := cl.NetworkPassphrase(ctx)
	if err != nil {
		// Unreachable or malformed RPC: the cross-check is skipped (partial),
		// not fatal, because the rest of the lint does not need it.
		return deps{fetch: d.fetch}, nil
	}
	if got != passphrase(o.network) {
		return deps{}, &configError{code: "rpc_network_mismatch"}
	}
	d.chain = cl
	return d, nil
}

// marshal renders the document. compact is one line (for pipes); otherwise it
// is indented for a human reading a terminal. Neither mode adds prose.
func marshal(d document, compact bool) (string, error) {
	var (
		b   []byte
		err error
	)
	if compact {
		b, err = json.Marshal(d)
	} else {
		b, err = json.MarshalIndent(d, "", "  ")
	}
	if err != nil {
		return "", err
	}
	return string(append(b, '\n')), nil
}

func write(w io.Writer, d document, compact bool) error {
	b, err := marshal(d, compact)
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, b)
	return err
}

// writeError prints a structured error document. The code is a machine value;
// details are never sentences (AGENTS.md §5) and never echo untrusted input.
func writeError(w io.Writer, exit int, code string) int {
	d := document{Schema: schemaID, Status: statusUnanalyzable, Checks: []check{}, Currencies: []currencyReport{},
		Findings: []check{}, NotChecked: []gap{},
		Error: &errorReport{Code: code}}
	if err := write(w, d, true); err != nil {
		return exitUsage
	}
	return exit
}
