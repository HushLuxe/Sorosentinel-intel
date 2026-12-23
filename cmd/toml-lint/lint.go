package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"mime"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/stellar/go-stellar-sdk/strkey"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/fetcher"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/tomldoc"
)

// Check ids. These are the machine-readable vocabulary of the document; a
// change here is a change to the `sorosentinel.toml/1` output, so add rather
// than rename.
const (
	checkURL              = "url"
	checkFetch            = "fetch"
	checkRedirect         = "redirect"
	checkCORS             = "cors_header"
	checkContentType      = "content_type"
	checkSize             = "toml_size"
	checkSecretKey        = "secret_key"
	checkParse            = "toml_parse"
	checkCurrenciesAbsent = "currencies"
	checkNetwork          = "network_passphrase"
	checkAccounts         = "accounts"
	checkCurrencyCode     = "currency_code"
	checkCurrencyID       = "currency_identifier"
	checkCurrencyIssuer   = "currency_issuer"
	checkCurrencyContract = "currency_contract"
	checkCurrencyDup      = "currency_duplicate"
	checkCurrencyLink     = "currency_toml_link"
	checkHomeDomain       = "issuer_home_domain"
	checkLookalike        = "lookalike_domain"
)

// Check results. `finding` is an observation about the file that does not meet
// SEP-1; `note` is an observation that is neither a pass nor a non-conformance.
const (
	resultOK         = "ok"
	resultFinding    = "finding"
	resultNote       = "note"
	resultNotChecked = "not_checked"
	resultUnanalyz   = "unanalyzable"
)

// Reasons recorded in facts, kept as codes rather than sentences (AGENTS.md §5:
// no free prose reaches the user; structured data only until a template exists).
const (
	reasonBlocked        = "blocked"
	reasonDNS            = "dns_failure"
	reasonTimeout        = "timeout"
	reasonUnreachable    = "unreachable"
	reasonTooLarge       = "too_large"
	reasonRedirectOffSit = "redirect_off_site"
	reasonNoRPC          = "no_rpc"
	reasonRPCError       = "rpc_error"
	reasonNoReference    = "no_reference_list"
	reasonNoDomain       = "no_domain"
	reasonStdinInput     = "stdin_input"
)

// check is one observation. Facts hold sanitized, untrusted-derived values;
// they are data, never a sentence.
type check struct {
	ID     string            `json:"check"`
	Result string            `json:"result"`
	Facts  map[string]string `json:"facts,omitempty"`
}

// currencyReport is one [[CURRENCIES]] entry, in file order.
type currencyReport struct {
	Index  int     `json:"index"`
	Code   string  `json:"code,omitempty"`
	Issuer string  `json:"issuer,omitempty"`
	Checks []check `json:"checks"`
}

type gap struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

type coverage struct {
	Checks     []string `json:"checks"`
	NotChecked []gap    `json:"not_checked"`
}

type fetchReport struct {
	Status      int    `json:"status"`
	FinalURL    string `json:"final_url,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	TOMLSHA256  string `json:"toml_sha256,omitempty"`
	Bytes       int    `json:"bytes"`
}

// errorReport is a machine code for a run that never reached the file, or
// reached it and could not analyze it. Codes only: no sentences, no input.
type errorReport struct {
	Code string `json:"code"`
}

// document is the stable `sorosentinel.toml/1` output.
type document struct {
	Schema  string `json:"schema"`
	AsOf    string `json:"as_of"`
	Network string `json:"network"`
	Domain  string `json:"domain"`
	URL     string `json:"url"`
	Status  string `json:"status"`
	// Findings and NotChecked are the CI-facing summary (#243): every
	// finding check flattened in document order, and the coverage gaps,
	// at the top level so CI can parse them without walking checks and
	// currencies. They are derived in settle(), never set by hand.
	Findings   []check          `json:"findings"`
	NotChecked []gap            `json:"not_checked"`
	Fetch      *fetchReport     `json:"fetch,omitempty"`
	Checks     []check          `json:"checks"`
	Currencies []currencyReport `json:"currencies"`
	Coverage   coverage         `json:"coverage"`
	Error      *errorReport     `json:"error,omitempty"`
}

func (d *document) findings() int {
	n := 0
	for _, c := range d.Checks {
		if c.Result == resultFinding {
			n++
		}
	}
	for _, cur := range d.Currencies {
		for _, c := range cur.Checks {
			if c.Result == resultFinding {
				n++
			}
		}
	}
	return n
}

func (d *document) unanalyzable() bool {
	if d.Error != nil {
		return true
	}
	for _, c := range d.Checks {
		if c.Result == resultUnanalyz {
			return true
		}
	}
	return false
}

// status sets d.Status from the checks. Order matters: a run that could not
// analyze the file never reports findings as its headline, and a run with
// findings never reports itself as merely partial.
func (d *document) settle() {
	switch {
	case d.unanalyzable():
		d.Status = statusUnanalyzable
	case d.findings() > 0:
		d.Status = statusFindings
	case len(d.Coverage.NotChecked) > 0:
		d.Status = statusPartial
	default:
		d.Status = statusNoIssues
	}
	d.Coverage.NotChecked = dedupeGaps(d.Coverage.NotChecked)
	d.Coverage.Checks = performed(d)
	// Derive the CI summary last, from the settled checks, in document
	// order (top-level checks, then each currency's checks in file
	// order) so repeated runs over the same input are byte-identical.
	d.Findings = []check{}
	for _, c := range d.Checks {
		if c.Result == resultFinding {
			d.Findings = append(d.Findings, c)
		}
	}
	for _, cur := range d.Currencies {
		for _, c := range cur.Checks {
			if c.Result == resultFinding {
				d.Findings = append(d.Findings, c)
			}
		}
	}
	d.NotChecked = d.Coverage.NotChecked
	if d.NotChecked == nil {
		d.NotChecked = []gap{}
	}
}

// dedupeGaps keeps coverage reproducible: the same (id, reason) appears once,
// in first-seen order.
func dedupeGaps(in []gap) []gap {
	seen := map[gap]bool{}
	out := make([]gap, 0, len(in))
	for _, g := range in {
		if seen[g] {
			continue
		}
		seen[g] = true
		out = append(out, g)
	}
	return out
}

// performed lists the check ids that ran, sorted, without duplicates.
func performed(d *document) []string {
	seen := map[string]bool{}
	add := func(cs []check) {
		for _, c := range cs {
			if c.Result != resultNotChecked {
				seen[c.ID] = true
			}
		}
	}
	add(d.Checks)
	for _, cur := range d.Currencies {
		add(cur.Checks)
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// getter is the fetcher surface this command needs; *fetcher.Fetcher satisfies
// it. There is deliberately no other HTTP client in this package.
type getter interface {
	Get(ctx context.Context, rawURL string) (fetcher.Result, error)
}

// chain is the Stellar RPC surface this command needs; *rpc.Client satisfies
// it. Both calls treat the endpoint as trusted configuration and the response
// as hostile input.
type chain interface {
	NetworkPassphrase(ctx context.Context) (string, error)
	HomeDomain(ctx context.Context, account string) (domain string, found bool, err error)
}

// input is everything the analysis depends on. AsOf is supplied by the caller
// (never read inside the checks) so the document is reproducible.
type input struct {
	Domain     string // normalized by entity.NormalizeKey
	Network    entity.Network
	AsOf       time.Time
	Passphrase string   // the chosen network's passphrase
	Reference  []string // normalized reference domains; empty means not checked
}

// analyze fetches and lints one domain's stellar.toml. It performs I/O only
// through g and c, so tests run it against a pinned test server and a fake
// chain.
func analyze(ctx context.Context, in input, g getter, c chain) document {
	d := document{
		Schema:  schemaID,
		AsOf:    in.AsOf.UTC().Format(time.RFC3339),
		Network: string(in.Network),
		Domain:  in.Domain,
		Status:  statusUnanalyzable,
		// Empty, not null: the document is consumed by machine readers and
		// the shape of `sorosentinel.toml/1` does not change with the input.
		Checks:     []check{},
		Currencies: []currencyReport{},
		Findings:   []check{},
		NotChecked: []gap{},
	}
	url, err := fetcher.StellarTOMLURL(in.Domain)
	if err != nil {
		d.Error = &errorReport{Code: "invalid_domain"}
		d.settle()
		return d
	}
	d.URL = url
	d.Checks = append(d.Checks, check{ID: checkURL, Result: resultOK, Facts: map[string]string{"scheme": "https"}})

	res, err := g.Get(ctx, url)
	if err != nil {
		d.Checks = append(d.Checks, check{ID: checkFetch, Result: resultUnanalyz, Facts: fetchErrorFacts(err)})
		d.settle()
		return d
	}
	d.Fetch = &fetchReport{Status: res.Status, Bytes: len(res.Body)}
	if res.FinalURL != "" {
		d.Fetch.FinalURL = cleanURL(res.FinalURL)
	}

	switch {
	case res.Status != http.StatusOK:
		d.Checks = append(d.Checks, check{ID: checkFetch, Result: resultUnanalyz,
			Facts: map[string]string{"reason": "http_status", "status": strconv.Itoa(res.Status)}})
		d.settle()
		return d
	case len(res.Body) > fetcher.MaxBodyBytes:
		// The fetcher caps the body; this is defence in depth for any other
		// getter, and the file is never parsed past the cap.
		d.Checks = append(d.Checks, check{ID: checkSize, Result: resultUnanalyz,
			Facts: map[string]string{"reason": reasonTooLarge, "bytes": strconv.Itoa(len(res.Body))}})
		d.settle()
		return d
	}
	d.Checks = append(d.Checks, check{ID: checkFetch, Result: resultOK,
		Facts: map[string]string{"status": strconv.Itoa(res.Status)}})

	if res.FinalURL != "" && !sameSiteURL(url, res.FinalURL) {
		// Not reached in practice: the fetcher's redirect policy refuses this
		// before the target is contacted. Kept so a different getter cannot
		// report another site's file under this domain.
		d.Checks = append(d.Checks, check{ID: checkRedirect, Result: resultUnanalyz,
			Facts: map[string]string{"reason": reasonRedirectOffSit}})
		d.settle()
		return d
	}

	d.Checks = append(d.Checks, corsResult(res.Header.Get("Access-Control-Allow-Origin")))
	ct, ctr := contentTypeResult(res.Header.Get("Content-Type"))
	d.Fetch.ContentType = ct
	d.Checks = append(d.Checks, ctr)
	d.Checks = append(d.Checks, check{ID: checkSize, Result: resultOK, Facts: map[string]string{"bytes": strconv.Itoa(len(res.Body))}})

	sum := sha256.Sum256(res.Body)
	d.Fetch.TOMLSHA256 = hex.EncodeToString(sum[:])

	checkBody(ctx, in, &d, res.Body, c)
	d.settle()
	return d
}

// analyzeStdin lints a stellar.toml read from stdin. The body is capped at the
// same limit as a fetched file; checks that need an HTTP response are recorded
// as not checked, never assumed to pass.
func analyzeStdin(ctx context.Context, in input, body []byte, c chain) document {
	d := document{
		Schema:     schemaID,
		AsOf:       in.AsOf.UTC().Format(time.RFC3339),
		Network:    string(in.Network),
		Domain:     in.Domain,
		Status:     statusUnanalyzable,
		Checks:     []check{},
		Currencies: []currencyReport{},
	}
	l := &linter{in: in, doc: &d}
	for _, id := range []string{checkURL, checkFetch, checkCORS, checkContentType} {
		l.notChecked(id, reasonStdinInput)
	}
	if len(body) > fetcher.MaxBodyBytes {
		d.Checks = append(d.Checks, check{ID: checkSize, Result: resultUnanalyz,
			Facts: map[string]string{"reason": reasonTooLarge, "bytes": strconv.Itoa(len(body))}})
		d.settle()
		return d
	}
	d.Checks = append(d.Checks, check{ID: checkSize, Result: resultOK,
		Facts: map[string]string{"bytes": strconv.Itoa(len(body))}})
	checkBody(ctx, in, &d, body, c)
	d.settle()
	return d
}

// checkBody applies the checks that do not depend on an HTTP response. It
// returns false when the body is not parseable TOML; the caller settles the
// document either way.
func checkBody(ctx context.Context, in input, d *document, body []byte, c chain) bool {
	if containsSecretSeed(string(body)) {
		// Never echo the value: the fact states presence only.
		d.Checks = append(d.Checks, check{ID: checkSecretKey, Result: resultFinding,
			Facts: map[string]string{"present": "true", "value": "redacted"}})
	}
	doc, err := tomldoc.Parse(body)
	if err != nil {
		d.Checks = append(d.Checks, check{ID: checkParse, Result: resultUnanalyz,
			Facts: map[string]string{"reason": "syntax"}})
		return false
	}
	parse := check{ID: checkParse, Result: resultOK}
	if len(strings.TrimSpace(string(body))) == 0 {
		// Valid TOML, nothing in it: a note, not an error (BUILD_PLAN_3-10 #6).
		parse.Result = resultNote
		parse.Facts = map[string]string{"reason": "empty_document"}
	}
	d.Checks = append(d.Checks, parse)

	l := &linter{in: in, doc: d}
	l.networkPassphrase(doc)
	l.accounts(doc)
	l.currencies(ctx, doc, c)
	l.lookalike()
	return true
}

// linter carries the state shared by the check groups.
type linter struct {
	in  input
	doc *document
}

func (l *linter) notChecked(id, reason string) {
	l.doc.Coverage.NotChecked = append(l.doc.Coverage.NotChecked, gap{ID: id, Reason: reason})
}

func (l *linter) networkPassphrase(doc tomldoc.Doc) {
	switch {
	case doc.NetworkPassphraseBad:
		l.doc.Checks = append(l.doc.Checks, check{ID: checkNetwork, Result: resultFinding,
			Facts: map[string]string{"reason": "wrong_type", "expected_network": string(l.in.Network)}})
	case doc.NetworkPassphrase == "":
		l.doc.Checks = append(l.doc.Checks, check{ID: checkNetwork, Result: resultFinding,
			Facts: map[string]string{"reason": "absent", "expected_network": string(l.in.Network)}})
	default:
		match := doc.NetworkPassphrase == l.in.Passphrase
		c := check{ID: checkNetwork, Result: resultOK,
			Facts: map[string]string{"expected_network": string(l.in.Network), "value": clean(doc.NetworkPassphrase, 64)}}
		if !match {
			c.Result = resultFinding
			c.Facts["matches_chosen_network"] = "false"
		}
		l.doc.Checks = append(l.doc.Checks, c)
	}
}

func (l *linter) accounts(doc tomldoc.Doc) {
	switch {
	case doc.AccountsBad:
		l.doc.Checks = append(l.doc.Checks, check{ID: checkAccounts, Result: resultFinding,
			Facts: map[string]string{"reason": "wrong_type"}})
	case len(doc.Accounts) == 0:
		l.doc.Checks = append(l.doc.Checks, check{ID: checkAccounts, Result: resultNote,
			Facts: map[string]string{"reason": "absent"}})
	default:
		for i, a := range doc.Accounts {
			facts := map[string]string{"index": strconv.Itoa(i), "value": cleanOrRedacted(a, 72)}
			c := check{ID: checkAccounts, Result: resultOK, Facts: facts}
			if !validAccount(a) {
				c.Result = resultFinding
				facts["reason"] = "not_a_G_strkey"
			}
			l.doc.Checks = append(l.doc.Checks, c)
		}
	}
}

func (l *linter) currencies(ctx context.Context, doc tomldoc.Doc, c chain) {
	if len(doc.Currencies) == 0 {
		l.doc.Checks = append(l.doc.Checks, check{ID: checkCurrenciesAbsent, Result: resultNote,
			Facts: map[string]string{"reason": "absent", "count": "0"}})
		return
	}
	seen := map[string]int{}
	var linked []int
	awaiting := map[string]bool{} // issuers that could have been cross-checked
	for i, cur := range doc.Currencies {
		rep := currencyReport{Index: i, Code: clean(cur.Code, 12), Issuer: cleanOrRedacted(cur.Issuer, 72)}
		add := func(c check) { rep.Checks = append(rep.Checks, c) }

		switch {
		case cur.Bad:
			add(check{ID: checkCurrencyCode, Result: resultFinding, Facts: map[string]string{"reason": "wrong_type"}})
		case cur.Code == "" && cur.CodeTemplate == "" && cur.Link != "":
			// SEP-1 allows an entry whose only field is toml="..."; the code
			// lives in the linked file, which this command does not fetch.
			add(check{ID: checkCurrencyCode, Result: resultOK, Facts: map[string]string{"via": "toml_link"}})
		case cur.Code == "" && cur.CodeTemplate == "":
			add(check{ID: checkCurrencyCode, Result: resultFinding, Facts: map[string]string{"reason": "absent"}})
		case cur.Code != "" && !validCode(cur.Code):
			add(check{ID: checkCurrencyCode, Result: resultFinding,
				Facts: map[string]string{"reason": "not_1_to_12_alphanumeric", "value": rep.Code}})
		default:
			add(check{ID: checkCurrencyCode, Result: resultOK})
		}

		// SEP-1: issuer is required for a Stellar asset, contract for a
		// SEP-41 token, toml for a linked per-currency file.
		if cur.Issuer == "" && cur.Contract == "" && cur.Link == "" {
			add(check{ID: checkCurrencyID, Result: resultFinding, Facts: map[string]string{"reason": "absent"}})
		} else {
			add(check{ID: checkCurrencyID, Result: resultOK})
		}

		if cur.Issuer != "" {
			facts := map[string]string{"issuer": rep.Issuer}
			cs := check{ID: checkCurrencyIssuer, Result: resultOK, Facts: facts}
			switch {
			case containsSecretSeed(cur.Issuer):
				// Never echo a secret seed, whatever field it arrived in.
				cs.Result = resultFinding
				facts["reason"] = "secret_key_present"
				facts["issuer"] = "redacted"
			case !validAccount(cur.Issuer):
				cs.Result = resultFinding
				facts["reason"] = "not_a_G_strkey"
			default:
				awaiting[cur.Issuer] = true
			}
			add(cs)
		}
		if cur.Contract != "" {
			facts := map[string]string{"contract": cleanOrRedacted(cur.Contract, 72)}
			cs := check{ID: checkCurrencyContract, Result: resultOK, Facts: facts}
			if !validContract(cur.Contract) {
				cs.Result = resultFinding
				facts["reason"] = "not_a_C_strkey"
			}
			add(cs)
		}
		if cur.Link != "" {
			linked = append(linked, i)
			add(check{ID: checkCurrencyLink, Result: resultNote,
				Facts: map[string]string{"reason": "linked_file_not_fetched", "url": cleanURL(cur.Link)}})
		}

		// Duplicate code:issuer (or code:contract) pairs. A code shared by
		// different issuers is legitimate and not counted.
		key := cur.Code + "\x00" + cur.Issuer + "\x00" + cur.CodeTemplate + "\x00" + cur.Contract
		if cur.Code == "" && cur.CodeTemplate == "" {
			key = ""
		}
		if key != "" {
			if first, dup := seen[key]; dup {
				add(check{ID: checkCurrencyDup, Result: resultFinding,
					Facts: map[string]string{"reason": "duplicate", "first_index": strconv.Itoa(first)}})
			} else {
				seen[key] = i
				add(check{ID: checkCurrencyDup, Result: resultOK})
			}
		}

		if cur.Issuer != "" && validAccount(cur.Issuer) {
			l.homeDomain(ctx, c, &rep, cur.Issuer)
		}
		l.doc.Currencies = append(l.doc.Currencies, rep)
	}

	if len(linked) > 0 {
		l.notChecked(checkCurrencyLink, "linked_file_not_fetched")
	}
	if len(awaiting) > 0 {
		switch {
		case l.in.Domain == "":
			l.notChecked(checkHomeDomain, reasonNoDomain)
		case c == nil:
			l.notChecked(checkHomeDomain, reasonNoRPC)
		}
	}
}

// homeDomain compares the issuer's on-chain home_domain with the domain the
// file was served from. A failed call is a coverage gap, never a pass.
func (l *linter) homeDomain(ctx context.Context, c chain, rep *currencyReport, issuer string) {
	if l.in.Domain == "" {
		rep.Checks = append(rep.Checks, check{ID: checkHomeDomain, Result: resultNotChecked,
			Facts: map[string]string{"reason": reasonNoDomain}})
		return
	}
	if c == nil {
		rep.Checks = append(rep.Checks, check{ID: checkHomeDomain, Result: resultNotChecked,
			Facts: map[string]string{"reason": reasonNoRPC}})
		return
	}
	hd, found, err := c.HomeDomain(ctx, issuer)
	switch {
	case err != nil:
		rep.Checks = append(rep.Checks, check{ID: checkHomeDomain, Result: resultNotChecked,
			Facts: map[string]string{"reason": reasonRPCError}})
		l.notChecked(checkHomeDomain, reasonRPCError)
	case !found:
		rep.Checks = append(rep.Checks, check{ID: checkHomeDomain, Result: resultNote,
			Facts: map[string]string{"reason": "issuer_account_absent"}})
	case hd == "":
		rep.Checks = append(rep.Checks, check{ID: checkHomeDomain, Result: resultNote,
			Facts: map[string]string{"reason": "home_domain_unset"}})
	default:
		norm, nerr := entity.NormalizeKey(entity.Domain, hd)
		switch {
		case nerr != nil || !validHomeDomain(hd):
			rep.Checks = append(rep.Checks, check{ID: checkHomeDomain, Result: resultFinding,
				Facts: map[string]string{"reason": "onchain_value_not_a_domain", "onchain": clean(hd, 64)}})
		case norm == l.in.Domain:
			rep.Checks = append(rep.Checks, check{ID: checkHomeDomain, Result: resultOK,
				Facts: map[string]string{"onchain": norm, "toml_domain": l.in.Domain}})
		default:
			rep.Checks = append(rep.Checks, check{ID: checkHomeDomain, Result: resultFinding,
				Facts: map[string]string{"reason": "differs", "onchain": norm, "toml_domain": l.in.Domain}})
		}
	}
}

func (l *linter) lookalike() {
	if l.in.Domain == "" {
		l.notChecked(checkLookalike, reasonNoDomain)
		return
	}
	if len(l.in.Reference) == 0 {
		l.notChecked(checkLookalike, reasonNoReference)
		return
	}
	match, ref := lookalike(l.in.Domain, l.in.Reference)
	c := check{ID: checkLookalike, Result: resultOK, Facts: map[string]string{"domain": l.in.Domain, "reference_count": strconv.Itoa(len(l.in.Reference))}}
	if match != "" {
		c.Result = resultFinding
		c.Facts["match"] = match
		c.Facts["reference"] = ref
	}
	l.doc.Checks = append(l.doc.Checks, c)
}

func corsResult(value string) check {
	c := check{ID: checkCORS, Result: resultOK, Facts: map[string]string{}}
	switch {
	case value == "":
		c.Result = resultFinding
		c.Facts["reason"] = "absent"
	case strings.TrimSpace(value) == "*":
		c.Facts["value"] = "*"
	default:
		c.Result = resultFinding
		c.Facts["reason"] = "not_wildcard"
		c.Facts["value"] = clean(value, 64)
	}
	return c
}

// contentTypeResult checks for a text content type. SEP-1 "recommends" a
// text/plain content type so browsers render the file; missing or non-text
// types are reported as findings because the task list treats them as
// conformance failures, and the fact carries the observed type.
func contentTypeResult(value string) (string, check) {
	c := check{ID: checkContentType, Result: resultOK, Facts: map[string]string{}}
	if value == "" {
		c.Result = resultFinding
		c.Facts["reason"] = "absent"
		return "", c
	}
	mt, _, err := mime.ParseMediaType(value)
	if err != nil {
		c.Result = resultFinding
		c.Facts["reason"] = "unparsable"
		c.Facts["value"] = clean(value, 64)
		return clean(value, 64), c
	}
	c.Facts["value"] = clean(mt, 64)
	if !strings.HasPrefix(mt, "text/") {
		c.Result = resultFinding
		c.Facts["reason"] = "not_text"
	}
	return clean(mt, 64), c
}

// fetchErrorFacts classifies why the fetch failed. The classification decides
// the document's status (always unanalyzable), never a clean result.
func fetchErrorFacts(err error) map[string]string {
	var dnsErr *net.DNSError
	var netErr net.Error
	facts := map[string]string{}
	switch {
	case errors.Is(err, fetcher.ErrTooLarge):
		facts["reason"] = reasonTooLarge
	case errors.Is(err, errOffSite):
		facts["reason"] = reasonRedirectOffSit
	case errors.Is(err, fetcher.ErrBlocked):
		facts["reason"] = reasonBlocked
	case errors.As(err, &dnsErr):
		facts["reason"] = reasonDNS
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		facts["reason"] = reasonTimeout
	default:
		facts["reason"] = reasonUnreachable
	}
	return facts
}

func validAccount(s string) bool {
	_, err := strkey.Decode(strkey.VersionByteAccountID, s)
	return err == nil
}

func validContract(s string) bool {
	_, err := strkey.Decode(strkey.VersionByteContract, s)
	return err == nil
}

// validCode mirrors the SEP-1 requirement: a code is 1 to 12 characters.
// Codes are ASCII alphanumerics (Stellar asset code rule).
func validCode(code string) bool {
	if len(code) == 0 || len(code) > 12 {
		return false
	}
	for i := 0; i < len(code); i++ {
		c := code[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}
