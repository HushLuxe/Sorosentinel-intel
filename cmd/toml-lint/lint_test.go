package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/stellar/go-stellar-sdk/strkey"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/fetcher"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest/xdrcompat/xdrtest"
)

var asOf = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

// issuer and otherIssuer are synthetic accounts from the repo's test helpers,
// so fixtures hold no real data.
var (
	issuer      = xdrtest.Address(7)
	otherIssuer = xdrtest.Address(8)
)

// contractID is a synthetic C... strkey for currency entries that are SEP-41
// tokens rather than Stellar assets.
func contractID(n byte) string {
	var k [32]byte
	for i := range k {
		k[i] = n
	}
	s, err := strkey.Encode(strkey.VersionByteContract, k[:])
	if err != nil {
		panic(err)
	}
	return s
}

// seed returns a synthetic S... strkey. It is generated in the test process
// and never committed or logged; nothing can spend from it.
func seed() string {
	var k [32]byte
	for i := range k {
		k[i] = 0x42
	}
	return strkey.MustEncode(strkey.VersionByteSeed, k[:])
}

// newFetcher starts a TLS server and pins a production fetcher (redirect
// policy included) to it. httptest's certificate is valid for example.com.
func newFetcher(t *testing.T, h http.HandlerFunc, allow func(netip.Addr) bool) *fetcher.Fetcher {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	tlsCfg := srv.Client().Transport.(*http.Transport).TLSClientConfig
	return fetcher.New(
		fetcher.WithRootCAs(tlsCfg),
		fetcher.WithTestServer(srv.Listener.Addr().String(), allow),
		fetcher.WithRedirectAllow(sameSite),
	)
}

// tomlHandler serves body with SEP-1's recommended headers.
func tomlHandler(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Write([]byte(body))
	}
}

func baseInput(domain string, refs ...string) input {
	return input{
		Domain:     domain,
		Network:    entity.Public,
		AsOf:       asOf,
		Passphrase: ingest.PublicPassphrase,
		Reference:  refs,
	}
}

var goodTOML = `VERSION = "2.0.0"
NETWORK_PASSPHRASE = "Public Global Stellar Network ; September 2015"
ACCOUNTS = ["` + issuer + `"]

[[CURRENCIES]]
code = "USDC"
issuer = "` + issuer + `"
`

// checkOf returns the last check with id from cs.
func checkOf(t *testing.T, cs []check, id string) check {
	t.Helper()
	for i := len(cs) - 1; i >= 0; i-- {
		if cs[i].ID == id {
			return cs[i]
		}
	}
	t.Fatalf("no %q check in %+v", id, cs)
	return check{}
}

func docCheck(t *testing.T, d document, id string) check {
	t.Helper()
	return checkOf(t, d.Checks, id)
}

func hasGap(d document, id, reason string) bool {
	for _, g := range d.Coverage.NotChecked {
		if g.ID == id && g.Reason == reason {
			return true
		}
	}
	return false
}

func TestCleanDocument(t *testing.T) {
	f := newFetcher(t, tomlHandler(goodTOML), loopbackOnly)
	c := &fakeChain{domains: map[string]string{issuer: "example.com"}}
	d := analyze(context.Background(), baseInput("example.com", "example.com"), f, c)
	if d.Status != statusNoIssues {
		t.Fatalf("status = %s, checks %+v, coverage %+v", d.Status, d.Checks, d.Coverage)
	}
	if len(d.Coverage.NotChecked) != 0 {
		t.Fatalf("not_checked = %+v", d.Coverage.NotChecked)
	}
	if d.Fetch.Status != 200 || d.Fetch.TOMLSHA256 == "" || d.Fetch.ContentType != "text/plain" {
		t.Fatalf("fetch = %+v", d.Fetch)
	}
	if got := d.Currencies[0].Checks; checkOf(t, got, checkHomeDomain).Result != resultOK {
		t.Fatalf("home domain = %+v", got)
	}
}

func TestDNSFailureIsUnanalyzable(t *testing.T) {
	g := stubGetter{err: &net.DNSError{Err: "no such host", Name: "example.com", IsNotFound: true}}
	d := analyze(context.Background(), baseInput("example.com"), g, nil)
	if d.Status != statusUnanalyzable || exitCode(d) != exitUnanalyzable {
		t.Fatalf("status = %s, exit = %d", d.Status, exitCode(d))
	}
	if got := docCheck(t, d, checkFetch); got.Facts["reason"] != reasonDNS {
		t.Fatalf("facts = %+v", got.Facts)
	}
}

// A host that resolves to a loopback/private address is refused at dial time,
// so the file is never read.
func TestPrivateAddressRefused(t *testing.T) {
	f := newFetcher(t, tomlHandler(goodTOML), fetcher.IsPublic)
	d := analyze(context.Background(), baseInput("example.com"), f, nil)
	if d.Status != statusUnanalyzable {
		t.Fatalf("status = %s", d.Status)
	}
	if got := docCheck(t, d, checkFetch); got.Facts["reason"] != reasonBlocked {
		t.Fatalf("facts = %+v", got.Facts)
	}
}

func TestRedirectOffSiteRefused(t *testing.T) {
	f := newFetcher(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://payments.example.net/.well-known/stellar.toml", http.StatusFound)
	}, loopbackOnly)
	d := analyze(context.Background(), baseInput("example.com"), f, nil)
	if d.Status != statusUnanalyzable {
		t.Fatalf("status = %s", d.Status)
	}
	if got := docCheck(t, d, checkFetch); got.Facts["reason"] != reasonRedirectOffSit {
		t.Fatalf("facts = %+v", got.Facts)
	}
}

func TestRedirectSameSiteAllowed(t *testing.T) {
	f := newFetcher(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "www.example.com" {
			http.Redirect(w, r, "https://www.example.com/.well-known/stellar.toml", http.StatusFound)
			return
		}
		tomlHandler(goodTOML)(w, r)
	}, loopbackOnly)
	d := analyze(context.Background(), baseInput("example.com", "example.com"), f, nil)
	if d.Status == statusUnanalyzable {
		t.Fatalf("same-site redirect refused: %+v", d.Checks)
	}
	if d.Fetch.FinalURL != "https://www.example.com" {
		t.Fatalf("final url = %q", d.Fetch.FinalURL)
	}
}

func TestNon200Status(t *testing.T) {
	f := newFetcher(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.WriteHeader(http.StatusNotFound)
	}, loopbackOnly)
	d := analyze(context.Background(), baseInput("example.com"), f, nil)
	if d.Status != statusUnanalyzable {
		t.Fatalf("status = %s", d.Status)
	}
	if got := docCheck(t, d, checkFetch); got.Facts["reason"] != "http_status" || got.Facts["status"] != "404" {
		t.Fatalf("facts = %+v", got.Facts)
	}
}

func TestOversizedBody(t *testing.T) {
	f := newFetcher(t, tomlHandler(strings.Repeat("a", fetcher.MaxBodyBytes+1)), loopbackOnly)
	d := analyze(context.Background(), baseInput("example.com"), f, nil)
	if d.Status != statusUnanalyzable {
		t.Fatalf("status = %s", d.Status)
	}
	if got := docCheck(t, d, checkFetch); got.Facts["reason"] != reasonTooLarge {
		t.Fatalf("facts = %+v", got.Facts)
	}
}

func TestNotTOML(t *testing.T) {
	f := newFetcher(t, tomlHandler("this is not a stellar.toml"), loopbackOnly)
	d := analyze(context.Background(), baseInput("example.com", "example.com"), f, nil)
	if d.Status != statusUnanalyzable {
		t.Fatalf("status = %s", d.Status)
	}
	if got := docCheck(t, d, checkParse); got.Facts["reason"] != "syntax" {
		t.Fatalf("facts = %+v", got.Facts)
	}
}

func TestEmptyFileIsANote(t *testing.T) {
	f := newFetcher(t, tomlHandler(""), loopbackOnly)
	d := analyze(context.Background(), baseInput("example.com", "example.com"), f, nil)
	// An empty file parses; it is unanalyzable only if the bytes are refused.
	// Its missing fields are reported as findings, never as an error.
	if d.Status != statusFindings || exitCode(d) != exitFindings {
		t.Fatalf("status = %s, exit = %d", d.Status, exitCode(d))
	}
	if got := docCheck(t, d, checkNetwork); got.Result != resultFinding || got.Facts["reason"] != "absent" {
		t.Fatalf("passphrase = %+v", got)
	}
	if got := docCheck(t, d, checkParse); got.Result != resultNote || got.Facts["reason"] != "empty_document" {
		t.Fatalf("parse = %+v", got)
	}
	if got := docCheck(t, d, checkCurrenciesAbsent); got.Result != resultNote {
		t.Fatalf("currencies = %+v", got)
	}
}

func TestNoCurrenciesIsANoteNotAnError(t *testing.T) {
	body := "NETWORK_PASSPHRASE = \"Public Global Stellar Network ; September 2015\"\n"
	f := newFetcher(t, tomlHandler(body), loopbackOnly)
	d := analyze(context.Background(), baseInput("example.com", "example.com"), f, nil)
	if d.Status != statusNoIssues {
		t.Fatalf("status = %s, checks %+v", d.Status, d.Checks)
	}
	if got := docCheck(t, d, checkCurrenciesAbsent); got.Result != resultNote || got.Facts["count"] != "0" {
		t.Fatalf("currencies = %+v", got)
	}
	// No issuer means no cross-check, so it is not a coverage gap.
	if hasGap(d, checkHomeDomain, reasonNoRPC) {
		t.Fatal("cross-check reported missing with no currency")
	}
}

// A hostile body: control characters, a bidi override, and a secret seed. The
// reader refuses the control characters and the seed is reported without being
// echoed anywhere in the document.
func TestHostileBodyControlCharsAndSeed(t *testing.T) {
	secret := seed()
	body := "VERSION = \"2.0.0\"\n# " + secret + "\nNETWORK_PASSPHRASE = \"Public\u202e Global Stellar Network ; September 2015\"\n"
	f := newFetcher(t, tomlHandler(body), loopbackOnly)
	d := analyze(context.Background(), baseInput("example.com", "example.com"), f, nil)
	if got := docCheck(t, d, checkSecretKey); got.Result != resultFinding || got.Facts["value"] != "redacted" {
		t.Fatalf("secret check = %+v", got)
	}
	out, err := marshal(d, true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, secret) {
		t.Fatal("document echoes a secret seed")
	}
	if strings.ContainsRune(out, 0x202e) {
		t.Fatal("document echoes a bidi override")
	}
	if d.Status == statusNoIssues {
		t.Fatal("hostile input reported as clean")
	}
}

func TestControlCharactersAreRefused(t *testing.T) {
	f := newFetcher(t, tomlHandler("VERSION = \"a\x01b\"\n"), loopbackOnly)
	d := analyze(context.Background(), baseInput("example.com", "example.com"), f, nil)
	if d.Status != statusUnanalyzable {
		t.Fatalf("status = %s", d.Status)
	}
	if got := docCheck(t, d, checkParse); got.Facts["reason"] != "syntax" {
		t.Fatalf("parse = %+v", got)
	}
}

func TestRPCUnreachableMarksCrossCheckNotChecked(t *testing.T) {
	body := `NETWORK_PASSPHRASE = "Public Global Stellar Network ; September 2015"
[[CURRENCIES]]
code = "USDC"
issuer = "` + issuer + `"
`
	f := newFetcher(t, tomlHandler(body), loopbackOnly)
	c := &fakeChain{err: errFakeRPC}
	d := analyze(context.Background(), baseInput("example.com", "example.com"), f, c)
	if d.Status != statusPartial || exitCode(d) != exitPartial {
		t.Fatalf("status = %s, exit = %d", d.Status, exitCode(d))
	}
	if !hasGap(d, checkHomeDomain, reasonRPCError) {
		t.Fatalf("not_checked = %+v", d.Coverage.NotChecked)
	}
	if got := checkOf(t, d.Currencies[0].Checks, checkHomeDomain); got.Result != resultNotChecked {
		t.Fatalf("home domain = %+v", got)
	}
}

func TestNoRPCLeavesCrossCheckNotChecked(t *testing.T) {
	body := `NETWORK_PASSPHRASE = "Public Global Stellar Network ; September 2015"
[[CURRENCIES]]
code = "USDC"
issuer = "` + issuer + `"
`
	f := newFetcher(t, tomlHandler(body), loopbackOnly)
	d := analyze(context.Background(), baseInput("example.com", "example.com"), f, nil)
	if d.Status != statusPartial {
		t.Fatalf("status = %s", d.Status)
	}
	if !hasGap(d, checkHomeDomain, reasonNoRPC) {
		t.Fatalf("not_checked = %+v", d.Coverage.NotChecked)
	}
}

func TestIssuerHomeDomainMatchAndMismatch(t *testing.T) {
	body := `NETWORK_PASSPHRASE = "Public Global Stellar Network ; September 2015"
[[CURRENCIES]]
code = "USDC"
issuer = "` + issuer + `"
[[CURRENCIES]]
code = "EURC"
issuer = "` + otherIssuer + `"
`
	f := newFetcher(t, tomlHandler(body), loopbackOnly)
	c := &fakeChain{domains: map[string]string{issuer: "example.com", otherIssuer: "elsewhere.example"}}
	d := analyze(context.Background(), baseInput("example.com", "example.com"), f, c)
	if got := checkOf(t, d.Currencies[0].Checks, checkHomeDomain); got.Result != resultOK {
		t.Fatalf("matching issuer = %+v", got)
	}
	got := checkOf(t, d.Currencies[1].Checks, checkHomeDomain)
	if got.Result != resultFinding || got.Facts["reason"] != "differs" || got.Facts["onchain"] != "elsewhere.example" {
		t.Fatalf("mismatched issuer = %+v", got)
	}
	if d.Status != statusFindings || exitCode(d) != exitFindings {
		t.Fatalf("status = %s, exit = %d", d.Status, exitCode(d))
	}
}

func TestIssuerAccountAbsentIsANote(t *testing.T) {
	body := `NETWORK_PASSPHRASE = "Public Global Stellar Network ; September 2015"
[[CURRENCIES]]
code = "USDC"
issuer = "` + issuer + `"
`
	f := newFetcher(t, tomlHandler(body), loopbackOnly)
	d := analyze(context.Background(), baseInput("example.com", "example.com"), f, &fakeChain{})
	got := checkOf(t, d.Currencies[0].Checks, checkHomeDomain)
	if got.Result != resultNote || got.Facts["reason"] != "issuer_account_absent" {
		t.Fatalf("home domain = %+v", got)
	}
}

func TestNetworkPassphraseMismatch(t *testing.T) {
	body := `NETWORK_PASSPHRASE = "Test SDF Network ; September 2015"
`
	f := newFetcher(t, tomlHandler(body), loopbackOnly)
	d := analyze(context.Background(), baseInput("example.com", "example.com"), f, nil)
	got := docCheck(t, d, checkNetwork)
	if got.Result != resultFinding || got.Facts["matches_chosen_network"] != "false" {
		t.Fatalf("passphrase = %+v", got)
	}
	if d.Status != statusFindings {
		t.Fatalf("status = %s", d.Status)
	}
}

func TestNetworkPassphraseAbsentAndWrongType(t *testing.T) {
	for name, body := range map[string]string{
		"absent":     "VERSION = \"2.0.0\"\n",
		"wrong type": "NETWORK_PASSPHRASE = 12\n",
	} {
		t.Run(name, func(t *testing.T) {
			f := newFetcher(t, tomlHandler(body), loopbackOnly)
			d := analyze(context.Background(), baseInput("example.com", "example.com"), f, nil)
			if got := docCheck(t, d, checkNetwork); got.Result != resultFinding {
				t.Fatalf("passphrase = %+v", got)
			}
		})
	}
}

func TestInvalidAccountsAndIssuers(t *testing.T) {
	body := `NETWORK_PASSPHRASE = "Public Global Stellar Network ; September 2015"
ACCOUNTS = ["` + issuer + `", "NOTAKEY"]
[[CURRENCIES]]
code = "USDC"
issuer = "` + issuer[:55] + `A"
`
	f := newFetcher(t, tomlHandler(body), loopbackOnly)
	d := analyze(context.Background(), baseInput("example.com", "example.com"), f, nil)
	var accountFindings int
	for _, c := range d.Checks {
		if c.ID == checkAccounts && c.Result == resultFinding {
			accountFindings++
		}
	}
	if accountFindings != 1 {
		t.Fatalf("account findings = %d, checks %+v", accountFindings, d.Checks)
	}
	if got := checkOf(t, d.Currencies[0].Checks, checkCurrencyIssuer); got.Result != resultFinding || got.Facts["reason"] != "not_a_G_strkey" {
		t.Fatalf("issuer = %+v", got)
	}
}

func TestDuplicateCodeIssuer(t *testing.T) {
	body := `NETWORK_PASSPHRASE = "Public Global Stellar Network ; September 2015"
[[CURRENCIES]]
code = "USDC"
issuer = "` + issuer + `"
[[CURRENCIES]]
code = "USDC"
issuer = "` + issuer + `"
[[CURRENCIES]]
code = "USDC"
issuer = "` + otherIssuer + `"
`
	f := newFetcher(t, tomlHandler(body), loopbackOnly)
	d := analyze(context.Background(), baseInput("example.com", "example.com"), f, nil)
	if got := checkOf(t, d.Currencies[1].Checks, checkCurrencyDup); got.Result != resultFinding || got.Facts["first_index"] != "0" {
		t.Fatalf("second entry = %+v", got)
	}
	if got := checkOf(t, d.Currencies[2].Checks, checkCurrencyDup); got.Result != resultOK {
		t.Fatalf("different issuer is not a duplicate: %+v", got)
	}
}

func TestContractTokenNeedsNoIssuer(t *testing.T) {
	body := `NETWORK_PASSPHRASE = "Public Global Stellar Network ; September 2015"
[[CURRENCIES]]
code = "TOK"
contract = "` + contractID(9) + `"
`
	f := newFetcher(t, tomlHandler(body), loopbackOnly)
	d := analyze(context.Background(), baseInput("example.com", "example.com"), f, nil)
	cs := d.Currencies[0].Checks
	if got := checkOf(t, cs, checkCurrencyContract); got.Result != resultOK {
		t.Fatalf("contract = %+v", got)
	}
	if got := checkOf(t, cs, checkCurrencyID); got.Result != resultOK {
		t.Fatalf("identifier = %+v", got)
	}
	if hasGap(d, checkHomeDomain, reasonNoRPC) {
		t.Fatal("cross-check reported missing for a contract-only entry")
	}
}

func TestLinkedCurrencyFileIsNotChecked(t *testing.T) {
	body := `NETWORK_PASSPHRASE = "Public Global Stellar Network ; September 2015"
[[CURRENCIES]]
toml = "https://example.com/.well-known/USDC.toml"
`
	f := newFetcher(t, tomlHandler(body), loopbackOnly)
	d := analyze(context.Background(), baseInput("example.com", "example.com"), f, nil)
	if !hasGap(d, checkCurrencyLink, "linked_file_not_fetched") {
		t.Fatalf("not_checked = %+v", d.Coverage.NotChecked)
	}
	if d.Status != statusPartial {
		t.Fatalf("status = %s", d.Status)
	}
}

func TestMissingCORSAndContentType(t *testing.T) {
	f := newFetcher(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{}`))
	}, loopbackOnly)
	d := analyze(context.Background(), baseInput("example.com", "example.com"), f, nil)
	if got := docCheck(t, d, checkCORS); got.Result != resultFinding || got.Facts["reason"] != "absent" {
		t.Fatalf("cors = %+v", got)
	}
	if got := docCheck(t, d, checkContentType); got.Result != resultFinding || got.Facts["reason"] != "not_text" {
		t.Fatalf("content type = %+v", got)
	}
}

func TestLookalikeDomain(t *testing.T) {
	body := "NETWORK_PASSPHRASE = \"Public Global Stellar Network ; September 2015\"\n"
	f := newFetcher(t, tomlHandler(body), loopbackOnly)

	// The reference list holds the confusable spelling, so the domain under
	// test cannot be reached by the test server's certificate.
	d := analyze(context.Background(), baseInput("example.com", "examp1e.com"), f, nil)
	got := docCheck(t, d, checkLookalike)
	if got.Result != resultFinding || got.Facts["match"] != "confusable" || got.Facts["reference"] != "examp1e.com" {
		t.Fatalf("lookalike = %+v", got)
	}

	// No reference list: the check is a coverage gap, never a pass.
	d = analyze(context.Background(), baseInput("example.com"), f, nil)
	if !hasGap(d, checkLookalike, reasonNoReference) {
		t.Fatalf("not_checked = %+v", d.Coverage.NotChecked)
	}
	if d.Status != statusPartial {
		t.Fatalf("status = %s", d.Status)
	}
}

func TestReproducibleForTheSameInputs(t *testing.T) {
	body := `NETWORK_PASSPHRASE = "Public Global Stellar Network ; September 2015"
[[CURRENCIES]]
code = "USDC"
issuer = "` + issuer + `"
`
	f := newFetcher(t, tomlHandler(body), loopbackOnly)
	c := &fakeChain{domains: map[string]string{issuer: "example.com"}}
	a := analyze(context.Background(), baseInput("example.com", "example.com"), f, c)
	b := analyze(context.Background(), baseInput("example.com", "example.com"), f, c)
	ja, err := marshal(a, true)
	if err != nil {
		t.Fatal(err)
	}
	jb, err := marshal(b, true)
	if err != nil {
		t.Fatal(err)
	}
	if ja != jb {
		t.Fatalf("documents differ:\n%s\n%s", ja, jb)
	}
	if a.AsOf != asOf.Format(time.RFC3339) {
		t.Fatalf("as_of = %s", a.AsOf)
	}
}

func TestTomlLintCurrencyDiagnostics(t *testing.T) {
	badIssuer := issuer[:55] + "A"
	if badIssuer == issuer {
		badIssuer = issuer[:55] + "B"
	}
	body := `NETWORK_PASSPHRASE = "Public Global Stellar Network ; September 2015"
[[CURRENCIES]]
code = "USDC"
issuer = "` + badIssuer + `"
[[CURRENCIES]]
issuer = "` + issuer + `"
[[CURRENCIES]]
code = "ABCDEFGHIJKLM"
issuer = "` + otherIssuer + `"
[[CURRENCIES]]
code = "DUP"
issuer = "` + issuer + `"
[[CURRENCIES]]
code = "DUP"
issuer = "` + issuer + `"
`
	f := newFetcher(t, tomlHandler(body), loopbackOnly)
	c := &fakeChain{domains: map[string]string{issuer: "example.com", otherIssuer: "example.com"}}
	d := analyze(context.Background(), baseInput("example.com", "example.com"), f, c)
	if len(d.Currencies) != 5 {
		t.Fatalf("currencies = %d, want 5", len(d.Currencies))
	}

	// Bad issuer checksum: a clear issuer finding with a reason code.
	bad := checkOf(t, d.Currencies[0].Checks, checkCurrencyIssuer)
	if bad.Result != resultFinding || bad.Facts["reason"] != "not_a_G_strkey" {
		t.Fatalf("bad issuer = %+v", bad)
	}
	if got := checkOf(t, d.Currencies[0].Checks, checkCurrencyCode); got.Result != resultOK {
		t.Fatalf("valid code = %+v", got)
	}

	// Missing code.
	missing := checkOf(t, d.Currencies[1].Checks, checkCurrencyCode)
	if missing.Result != resultFinding || missing.Facts["reason"] != "absent" {
		t.Fatalf("missing code = %+v", missing)
	}

	// Code longer than 12 characters.
	long := checkOf(t, d.Currencies[2].Checks, checkCurrencyCode)
	if long.Result != resultFinding || long.Facts["reason"] != "not_1_to_12_alphanumeric" {
		t.Fatalf("long code = %+v", long)
	}

	// Duplicate (code, issuer) entry.
	if got := checkOf(t, d.Currencies[3].Checks, checkCurrencyDup); got.Result != resultOK {
		t.Fatalf("first duplicate entry = %+v", got)
	}
	dup := checkOf(t, d.Currencies[4].Checks, checkCurrencyDup)
	if dup.Result != resultFinding || dup.Facts["first_index"] != "3" {
		t.Fatalf("duplicate entry = %+v", dup)
	}

	for _, cur := range d.Currencies {
		for _, ch := range cur.Checks {
			if ch.Result == resultFinding && (ch.ID == "" || ch.Facts["reason"] == "") {
				t.Fatalf("finding lacks a diagnostic code or reason: %+v", ch)
			}
		}
	}
	if d.Status != statusFindings || exitCode(d) != exitFindings {
		t.Fatalf("status = %s, exit = %d", d.Status, exitCode(d))
	}
}

// --- test doubles -------------------------------------------------------

func loopbackOnly(a netip.Addr) bool { return a.IsLoopback() }

type stubGetter struct {
	res fetcher.Result
	err error
}

func (s stubGetter) Get(context.Context, string) (fetcher.Result, error) { return s.res, s.err }

type fakeChain struct {
	domains map[string]string
	err     error
}

var errFakeRPC = errors.New("rpc: unreachable")

func (f *fakeChain) NetworkPassphrase(context.Context) (string, error) {
	return ingest.PublicPassphrase, nil
}

func (f *fakeChain) HomeDomain(_ context.Context, account string) (string, bool, error) {
	if f.err != nil {
		return "", false, f.err
	}
	d, ok := f.domains[account]
	return d, ok, nil
}

// The document shape does not change with the input: absent lists are `[]`,
// never `null`, so a reader of `sorosentinel.toml/1` sees one schema.
func TestDocumentShapeIsStable(t *testing.T) {
	g := stubGetter{err: &net.DNSError{Err: "no such host", Name: "example.com", IsNotFound: true}}
	d := analyze(context.Background(), baseInput("example.com"), g, nil)
	out, err := marshal(d, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"currencies":[]`, `"checks":[`, `"schema":"` + schemaID + `"`, `"status":"` + statusUnanalyzable + `"`} {
		if !strings.Contains(out, want) {
			t.Fatalf("document lacks %s:\n%s", want, out)
		}
	}
	if !strings.HasSuffix(out, "\n") || strings.Count(out, "\n") != 1 {
		t.Fatalf("compact document is not one line: %q", out)
	}
}
