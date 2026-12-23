package main

import (
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/stellar/go-stellar-sdk/strkey"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
)

// maxReference bounds a --reference file. The list is curated input, not
// attacker-controlled, but it is still read with a cap.
const maxReference = 1000

// maxHomeDomainBytes is the classic Stellar account home_domain limit
// (SetOptionsOp.home_domain is a string32).
const maxHomeDomainBytes = 32

// validHomeDomain reports whether s is a Stellar account home_domain: an ASCII
// domain name no longer than 32 bytes, without scheme, port, path or other URL
// components. Punycode (xn--) labels are ASCII and pass the same domain-shape
// rules.
func validHomeDomain(s string) bool {
	if len(s) == 0 || len(s) > maxHomeDomainBytes {
		return false
	}
	_, err := entity.NormalizeKey(entity.Domain, s)
	return err == nil
}

// errOffSite marks a redirect the host policy refuses. The fetcher wraps it in
// ErrBlocked, so a caller can tell "off-site redirect" from "private address".
var errOffSite = errors.New("redirect off site")

// clean makes an attacker-controlled string safe to place in the document.
// Control characters (C0, DEL, C1), bidi overrides/embeddings and zero-width
// characters are removed, invalid UTF-8 is replaced, and the result is capped
// in runes. Values are data in a JSON document: nothing here is linkified or
// turned into a sentence (AGENTS.md §5).
func clean(s string, max int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	var b strings.Builder
	n := 0
	for _, r := range s {
		if !printable(r) {
			continue
		}
		if n >= max {
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// printable reports whether r may appear in an echoed value. Zero-width,
// bidi-control and line/paragraph separators are excluded because they let an
// attacker reorder or hide the visible string.
func printable(r rune) bool {
	switch {
	case r < 0x20, r == 0x7f, r >= 0x80 && r <= 0x9f:
		return false
	case r == 0x200b, r == 0x200c, r == 0x200d, r == 0x200e, r == 0x200f:
		return false
	case r >= 0x202a && r <= 0x202e:
		return false
	case r >= 0x2066 && r <= 0x2069:
		return false
	case r == 0xfeff:
		return false
	case r == '\u2028', r == '\u2029':
		return false
	}
	return true
}

// cleanOrRedacted cleans s, but a value that contains a Stellar secret seed is
// replaced by a marker instead of echoed.
func cleanOrRedacted(s string, max int) string {
	if containsSecretSeed(s) {
		return "redacted"
	}
	return clean(s, max)
}

// cleanURL keeps only the scheme and host of an untrusted URL, and drops it
// entirely if it is not https. A URL from the file is a claim, and this
// command never fetches it (linked per-currency files are reported as
// not_checked).
func cleanURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return ""
	}
	return "https://" + clean(strings.ToLower(u.Hostname()), 253)
}

// containsSecretSeed reports whether s contains a valid Stellar secret seed
// (an S... strkey). Inputs are scanned with this before anything is echoed or
// logged; a match is reported as a fact with a redacted value, never printed.
func containsSecretSeed(s string) bool {
	const seedLen = 56 // "S" + 55 base32 characters
	for i := 0; i+seedLen <= len(s); i++ {
		if s[i] != 'S' {
			continue
		}
		// Start of a token only: a seed inside a longer base32 run is not one.
		if i > 0 && isBase32(s[i-1]) {
			continue
		}
		if _, err := strkey.Decode(strkey.VersionByteSeed, s[i:i+seedLen]); err == nil {
			return true
		}
	}
	return false
}

func isBase32(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= '2' && c <= '7'
}

// sameSite reports whether to stays on the requested site. Only the requested
// host and its parent/child hosts are allowed, which is a subset of "same
// registrable domain" (foo.co.uk and bar.co.uk are refused) because this repo
// has no public-suffix list and adding one is a dependency decision.
//
// TODO(verify): a full registrable-domain comparison needs the public suffix
// list (golang.org/x/net/publicsuffix is present in go.sum but not a direct
// dependency; adding it needs approval).
func sameSite(from, to *url.URL) error {
	a, b := strings.ToLower(strings.TrimSuffix(from.Hostname(), ".")), strings.ToLower(strings.TrimSuffix(to.Hostname(), "."))
	switch {
	case a == "" || b == "":
		return errOffSite
	case a == b:
		return nil
	case strings.HasSuffix(b, "."+a):
		return nil // downward: example.com -> www.example.com
	case strings.HasSuffix(a, "."+b) && strings.Contains(b, "."):
		return nil // upward, but never to a bare top-level label
	}
	return errOffSite
}

// sameSiteURL is the post-fetch check: the final URL must stay on the site the
// domain asked for.
func sameSiteURL(requested, final string) bool {
	a, err := url.Parse(requested)
	if err != nil {
		return false
	}
	b, err := url.Parse(final)
	if err != nil {
		return false
	}
	return sameSite(a, b) == nil
}

// lookalike compares a normalized domain with a reference list and returns the
// match kind and the reference it matched. The comparison uses the same ASCII
// confusable rules as internal/detectors/assetlookalike (0/O, 1/I, 5/S, 2/Z,
// 8/B, l read as I or L), applied to the whole domain with "www." and hyphens
// dropped. An exact match is the reference itself, not a look-alike.
//
// TODO(verify): Unicode/punycode homoglyphs need the planned
// internal/detectors/domainconfusable package (docs/project_structure.md §7),
// which does not exist yet; entity.NormalizeKey rejects non-ASCII domains, so
// punycode (xn--) labels are compared as opaque ASCII here.
func lookalike(domain string, refs []string) (kind, ref string) {
	sk := domainSkeleton(domain)
	for _, r := range refs {
		if r == domain {
			continue
		}
		rs := domainSkeleton(r)
		for _, a := range sk {
			for _, b := range rs {
				if a == b && a != "" {
					return "confusable", r
				}
			}
		}
	}
	return "", ""
}

// domainSkeleton returns the two readings of a domain, which differ only in
// how a lowercase l is read (as I, or as L).
func domainSkeleton(domain string) [2]string {
	d := strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(domain, ".")), "www.")
	d = strings.ReplaceAll(d, "-", "")
	return [2]string{skeleton(d, 'i'), skeleton(d, 'l')}
}

// skeleton maps a domain to a canonical form in which confusable domains are
// equal. Input is ASCII (entity.NormalizeKey guarantees it).
func skeleton(s string, lAs byte) string {
	b := []byte(s)
	for i, c := range b {
		switch c {
		case 'l':
			c = lAs
		case '0':
			c = 'o'
		case '1':
			c = 'i'
		case '5':
			c = 's'
		case '2':
			c = 'z'
		case '8':
			c = 'b'
		}
		b[i] = c
	}
	return string(b)
}

// referenceList parses a --reference file body: one normalized domain per
// line, "#" comments, blank lines ignored. Duplicates are collapsed and the
// result is sorted so a run is reproducible. The caller refuses the file
// before calling this if it contains a secret seed.
func referenceList(body []byte) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		d, err := entity.NormalizeKey(entity.Domain, line)
		if err != nil {
			return nil, fmt.Errorf("reference line is not a domain: %v", err)
		}
		if seen[d] {
			continue
		}
		seen[d] = true
		if len(out) >= maxReference {
			return nil, errors.New("too many reference domains")
		}
		out = append(out, d)
	}
	sort.Strings(out)
	return out, nil
}
