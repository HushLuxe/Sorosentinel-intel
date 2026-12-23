package main

import (
	"net/url"
	"strconv"
	"strings"
	"testing"
)

// Every class of character that can reorder or hide text is dropped, and the
// result stays valid UTF-8.
func TestCleanStripsHiddenCharacters(t *testing.T) {
	in := "a\x00b\x1bc\x7fd\xc2\x85e\u200bf\u202eg\u2066h\ufeffi\u2028j"
	if got := clean(in, 100); got != "abcdefghij" {
		t.Fatalf("clean = %q", got)
	}
	if got := clean("ok\xffbad", 100); got != "ok\uFFFDbad" {
		t.Fatalf("invalid utf-8 = %q", got)
	}
	if got := clean(strings.Repeat("x", 10), 3); got != "xxx" {
		t.Fatalf("rune cap = %q", got)
	}
	if got := clean("keep-me_ok", 100); got != "keep-me_ok" {
		t.Fatalf("printable changed: %q", got)
	}
}

// validHomeDomain enforces the classic Stellar home_domain shape: an ASCII
// domain of at most 32 bytes with no scheme, port, path or invalid characters.
func TestValidHomeDomain(t *testing.T) {
	valid := []string{
		"example.com",
		"sub.example.com",
		"xn--bcher-kva.example",                  // punycode label
		"XN--BCHER-KVA.EXAMPLE",                  // uppercase ASCII is normalized
		strings.Repeat("a", 20) + ".example.com", // exactly 32 bytes
	}
	for _, d := range valid {
		if !validHomeDomain(d) {
			t.Errorf("valid domain %q rejected", d)
		}
	}
	invalid := map[string]string{
		"over 32 bytes":    strings.Repeat("a", 21) + ".example.com",
		"over 32 punycode": "xn--bcher-kva-" + strings.Repeat("a", 20) + ".example",
		"embedded scheme":  "https://example.com",
		"trailing path":    "example.com/stellar.toml",
		"port":             "example.com:443",
		"invalid chars":    "exa_mple.com",
		"space":            "exa mple.com",
		"non-ASCII":        "exämple.com",
		"single label":     "localhost",
		"empty":            "",
	}
	for name, d := range invalid {
		t.Run(name, func(t *testing.T) {
			if validHomeDomain(d) {
				t.Fatalf("invalid domain %q accepted", d)
			}
		})
	}
}

func TestCleanOrRedacted(t *testing.T) {
	seed := seed()
	if got := cleanOrRedacted("issuer "+seed, 100); got != "redacted" {
		t.Fatalf("seed not redacted: %q", got)
	}
	if got := cleanOrRedacted("GAAA\x00", 100); got != "GAAA" {
		t.Fatalf("clean = %q", got)
	}
}

// A base32 run that merely starts with S is not a seed, and a seed embedded in
// a longer token is not treated as one.
func TestContainsSecretSeed(t *testing.T) {
	seed := seed()
	if !containsSecretSeed("value=" + seed) {
		t.Fatal("seed not detected")
	}
	if !containsSecretSeed(seed + "?x=1") {
		t.Fatal("seed followed by punctuation not detected")
	}
	if containsSecretSeed("S" + strings.Repeat("A", 55)) {
		t.Fatal("invalid seed reported")
	}
	if containsSecretSeed("X" + seed) {
		t.Fatal("seed inside a longer base32 token reported")
	}
	if containsSecretSeed("") {
		t.Fatal("empty input reported")
	}
}

// cleanURL keeps scheme and host only, refuses anything that is not a plain
// https URL, and never echoes credentials.
func TestCleanURL(t *testing.T) {
	cases := map[string]string{
		"https://Example.COM/path?q=1#f": "https://example.com",
		"http://example.com/x":           "",
		"https://user:pw@example.com/x":  "",
		"https:///nohost":                "",
		"://bad":                         "",
		"":                               "",
	}
	for in, want := range cases {
		if got := cleanURL(in); got != want {
			t.Errorf("cleanURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSameSite(t *testing.T) {
	mustURL := func(s string) *url.URL {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	allowed := [][2]string{
		{"https://example.com/a", "https://example.com/b"},
		{"https://example.com/a", "https://www.example.com/b"},
		{"https://www.example.com/a", "https://example.com/b"},
		{"https://example.com.", "https://example.com"},
	}
	for _, c := range allowed {
		if err := sameSite(mustURL(c[0]), mustURL(c[1])); err != nil {
			t.Errorf("%s -> %s refused: %v", c[0], c[1], err)
		}
	}
	refused := [][2]string{
		{"https://example.com/a", "https://example.net/b"},
		{"https://example.com/a", "https://com/b"},
		{"https://example.com/a", "https://evil-example.com/b"},
		{"https://example.co.uk/a", "https://example.co.uk.evil.com/b"},
	}
	for _, c := range refused {
		if err := sameSite(mustURL(c[0]), mustURL(c[1])); err == nil {
			t.Errorf("%s -> %s allowed", c[0], c[1])
		}
	}
}

func TestSameSiteURLRejectsGarbage(t *testing.T) {
	if sameSiteURL("https://example.com/x", "https://example.com/y") != true {
		t.Fatal("same host refused")
	}
	if sameSiteURL("https://example.com/x", "https://example.net/y") != false {
		t.Fatal("other host allowed")
	}
	if sameSiteURL("https://example.com/x", "://bad") != false {
		t.Fatal("unparsable final URL allowed")
	}
	if sameSiteURL("://bad", "https://example.com/y") != false {
		t.Fatal("unparsable requested URL allowed")
	}
}

func TestLookalike(t *testing.T) {
	refs := []string{"example.com", "stellar.org"}
	if kind, ref := lookalike("example.com", refs); kind != "" {
		t.Fatalf("exact match reported as %q against %q", kind, ref)
	}
	for domain, want := range map[string]string{
		"examp1e.com":     "example.com", // 1 for l
		"exampIe.com":     "example.com", // capital I for l
		"ste11ar.org":     "stellar.org", // 1 for l
		"www.example.com": "example.com",
		"ex-ample.com":    "example.com",
	} {
		kind, ref := lookalike(domain, refs)
		if kind != "confusable" || ref != want {
			t.Errorf("lookalike(%q) = %q,%q, want confusable,%q", domain, kind, ref, want)
		}
	}
	if kind, _ := lookalike("other.net", refs); kind != "" {
		t.Fatalf("unrelated domain reported as %q", kind)
	}
	if kind, _ := lookalike("example.com", nil); kind != "" {
		t.Fatalf("no reference list reported as %q", kind)
	}
}

func TestReferenceList(t *testing.T) {
	body := []byte("# curated\nExample.COM\n\nexample.com  # duplicate\n\nStellar.org\n")
	got, err := referenceList(body)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"example.com", "stellar.org"}
	if len(got) != len(want) {
		t.Fatalf("list = %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("list = %v, want %v", got, want)
		}
	}

	if _, err := referenceList([]byte("not a domain\n")); err == nil {
		t.Fatal("non-domain line accepted")
	}
	if _, err := referenceList([]byte("exämple.com\n")); err == nil {
		t.Fatal("non-ASCII line accepted")
	}
	var many strings.Builder
	for i := 0; i <= maxReference; i++ {
		many.WriteString("host")
		many.WriteString(strconv.Itoa(i))
		many.WriteString(".com\n")
	}
	if _, err := referenceList([]byte(many.String())); err == nil {
		t.Fatal("over-long list accepted")
	}
	if got, err := referenceList(nil); err != nil || len(got) != 0 {
		t.Fatalf("empty body = %v, %v", got, err)
	}
}
