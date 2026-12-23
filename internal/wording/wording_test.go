package wording

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/signal"
	root "github.com/SoroSentinel/Sorosentinel-intel/wording"
)

func testConfig() Config {
	return Config{MethodologyURL: "https://sorosentinel.invalid/m", ReviewURL: "https://sorosentinel.invalid/r"}
}

// The standard attribution is the mandatory legal disclaimer. It must parse,
// keep its required text and placeholders, and pass the blocklist lint.
func TestStandardAttributionLoadsAndLints(t *testing.T) {
	reg, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	a, ok := reg.attributions["standard_v1"]
	if !ok {
		t.Fatal("standard_v1 attribution not loaded")
	}
	if a.ID != "standard_v1" {
		t.Fatalf("id = %q", a.ID)
	}
	if strings.TrimSpace(a.Text) == "" {
		t.Fatal("attribution text is empty")
	}
	if !strings.Contains(a.Text, "indicator, not a determination of intent or wrongdoing") {
		t.Fatalf("disclaimer text missing: %q", a.Text)
	}
	if len(lintStatus(a.Status)) > 0 {
		t.Fatalf("status = %q", a.Status)
	}
	for _, slot := range requiredAttributionSlots {
		if !strings.Contains(a.Text, "{"+slot+"}") {
			t.Errorf("missing required placeholder {%s}", slot)
		}
	}
	if terms := reg.BlockedTerms(a.Text); len(terms) > 0 {
		t.Fatalf("blocked terms in attribution: %v", terms)
	}
	for _, p := range reg.Lint() {
		if p.Where == "attribution standard_v1" {
			t.Fatalf("attribution lint problem: %v", p)
		}
	}
}

func TestEmbeddedRegistryLintsClean(t *testing.T) {
	reg, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	if p := reg.Lint(); len(p) > 0 {
		t.Fatalf("lint problems: %v", p)
	}
}

// The shipped template is a draft until counsel approves it, so production
// rendering must fail closed and leave only facts.
func TestEmbeddedDraftTemplateFailsClosed(t *testing.T) {
	reg, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	rnd, err := NewRenderer(reg, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	asset, _ := NewValue(SlotAssetKey, "USDC:GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")
	issuer, _ := NewValue(SlotAccount, "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF")
	req := Request{
		TemplateID: "asset.lookalike.v1", Level: signal.Caution,
		AsOf: time.Date(2026, 10, 26, 14, 2, 0, 0, time.UTC), Method: "D-ASSET-LOOKALIKE", RulesetVersion: "2026.10.1",
		Slots: map[string]Value{"known_asset": asset, "known_issuer": issuer},
	}
	stmt, err := rnd.Render(req)
	var we *Error
	if !errors.As(err, &we) || we.Code != ErrNotApproved {
		t.Fatalf("want not_approved, got %v", err)
	}
	if stmt.Text != "" || stmt.Attribution != "" {
		t.Fatal("prose returned on failure")
	}
	if f := Facts(req); f["known_issuer"] == "" || f["as_of"] != "2026-10-26T14:02:00Z" {
		t.Fatalf("facts fallback incomplete: %v", f)
	}
}

// Unknown, mistyped or empty template IDs must fail closed with the typed
// ErrUnknownTemplate error: never an empty statement and never a panic.
func TestRendererUnknownTemplateID(t *testing.T) {
	reg, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	rnd, err := NewRenderer(reg, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{
		"",
		"no.such.template",
		"asset.lookalike",       // real ID missing the version suffix
		"asset.lookalike.v2",    // real template, wrong version
		"Asset.Lookalike.V1",    // real template, wrong case
		"asset.lookalike.v1 ",   // real template, trailing space
		"../asset.lookalike.v1", // traversal-looking input
	} {
		stmt, err := rnd.Render(Request{TemplateID: id})
		var we *Error
		if !errors.As(err, &we) || we.Code != ErrUnknownTemplate {
			t.Errorf("%q: want ErrUnknownTemplate, got %v", id, err)
			continue
		}
		if stmt.Text != "" || stmt.Attribution != "" {
			t.Errorf("%q: prose returned on failure", id)
		}
	}
}

func TestBlocklistMatching(t *testing.T) {
	reg, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	hits := []string{"Scam", "SCAMS", "scammed", "rug  pull", "rug-pull", "Rug_Pulls", "designed to", "fraudulent", "hacker", "Ponzi"}
	for _, s := range hits {
		if len(reg.BlockedTerms("x "+s+" y")) == 0 {
			t.Errorf("%q not blocked", s)
		}
	}
	misses := []string{"scampi", "hackathon", "fakery", "designer", "unsafe-ish"}
	for _, s := range misses {
		if got := reg.BlockedTerms(s); len(got) > 0 {
			t.Errorf("%q falsely blocked: %v", s, got)
		}
	}
}

func lintOne(t *testing.T, tmpl Template) []string {
	t.Helper()
	reg, err := NewRegistry([]Template{tmpl}, []Attribution{{
		ID: "a_v1", Status: StatusApproved,
		Text: "{method} {ruleset_version} {as_of}. This is an indicator, not a determination of intent or wrongdoing. {methodology_url} {review_url}",
	}}, Blocklist{Terms: []string{"scam", "designed to"}})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, p := range reg.Lint() {
		out = append(out, p.Msg)
	}
	return out
}

func TestLintCatchesBadTemplates(t *testing.T) {
	good := Template{
		ID: "x.y.v1", SignalLevels: []signal.Public{signal.Caution},
		Text: "Asset {asset} observed {as_of}.", Slots: map[string]SlotType{"asset": SlotAssetKey},
		Attribution: "a_v1", Status: StatusDraft,
	}
	if p := lintOne(t, good); len(p) > 0 {
		t.Fatalf("good template flagged: %v", p)
	}
	cases := map[string]func(*Template){
		"blocked terms: scam":     func(t *Template) { t.Text = "This scam {asset} {as_of}" },
		"blocked terms: designed": func(t *Template) { t.Text = "Contract designed  to {asset}" },
		"not declared":            func(t *Template) { t.Text = "{asset} {other}" },
		"declared but unused":     func(t *Template) { t.Text = "nothing here" },
		"is reserved":             func(t *Template) { t.Slots = map[string]SlotType{"asset": SlotAssetKey, "as_of": SlotTimestamp} },
		"unknown type":            func(t *Template) { t.Slots = map[string]SlotType{"asset": "free_text"} },
		"not found":               func(t *Template) { t.Attribution = "missing_v1" },
		"printable ASCII":         func(t *Template) { t.Text = "Asset {asset} scаm" },
		"unknown status":          func(t *Template) { t.Status = "approved" },
		"unmatched":               func(t *Template) { t.Text = "Asset {asset" },
		"signal_levels is empty":  func(t *Template) { t.SignalLevels = nil },
		"not both":                func(t *Template) { t.Severities = []Severity{"high"} },
		"unknown severity":        func(t *Template) { t.SignalLevels = nil; t.Severities = []Severity{"severe"} },
		"unknown signal level":    func(t *Template) { t.SignalLevels = []signal.Public{"malicious"} },
		"id must look like":       func(t *Template) { t.ID = "Bad ID" },
	}
	for want, mutate := range cases {
		tmpl := good
		tmpl.Slots = map[string]SlotType{"asset": SlotAssetKey}
		mutate(&tmpl)
		p := lintOne(t, tmpl)
		if !strings.Contains(strings.Join(p, "|"), want) {
			t.Errorf("%s: problems %v do not mention %q", want, p, want)
		}
	}
}

func TestLintDocumentReportsLines(t *testing.T) {
	reg, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	doc := "# Title\nThis asset is FAKE.\nA neutral line.\nIt was designed  to mislead."
	p := reg.LintDocument("page.md", doc)
	if len(p) != 2 || p[0].Where != "page.md:2" || p[1].Where != "page.md:4" {
		t.Fatalf("problems = %v", p)
	}
	if got := reg.LintDocument("ok.md", "No signals were observed as of the stated time."); len(got) != 0 {
		t.Fatalf("clean text flagged: %v", got)
	}
}

func TestLintRequiresAttributionDisclaimer(t *testing.T) {
	reg, err := NewRegistry(nil, []Attribution{{ID: "a_v1", Status: StatusApproved, Text: "{method} {as_of}"}},
		Blocklist{Terms: []string{"scam"}})
	if err != nil {
		t.Fatal(err)
	}
	msgs := ""
	for _, p := range reg.Lint() {
		msgs += p.Msg + "|"
	}
	for _, want := range []string{"{methodology_url}", "{review_url}", "not a determination"} {
		if !strings.Contains(msgs, want) {
			t.Errorf("missing problem about %s: %s", want, msgs)
		}
	}
}

func TestNewRendererRejectsUnsafeConfig(t *testing.T) {
	for _, u := range []string{"", "http://x.invalid/m", "javascript:alert(1)", "https://user@x.invalid/", "https://x.invalid/‮"} {
		if _, err := NewRenderer(&Registry{}, Config{MethodologyURL: u, ReviewURL: "https://x.invalid/r"}); err == nil {
			t.Errorf("accepted %q", u)
		}
	}
}

func TestNewValueRejectsControlCharacters(t *testing.T) {
	for _, s := range []string{"example.com\n", "exa‏mple.com", "example.com\x00", "⁦example.com"} {
		if _, err := NewValue(SlotDomain, s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

// benchmarkApprovedRenderer returns a renderer whose copies of the embedded
// templates are approved, so the benchmark exercises the full render path
// (slot checks, filling and the blocklist scan) rather than failing closed.
func benchmarkApprovedRenderer(b *testing.B) (*Renderer, Request) {
	b.Helper()
	base, err := LoadEmbedded()
	if err != nil {
		b.Fatal(err)
	}
	var bl Blocklist
	if err := decodeFile(root.FS, "blocklist.yaml", &bl); err != nil {
		b.Fatal(err)
	}
	tmpls := make([]Template, 0, len(base.templates))
	for _, tmpl := range base.templates {
		tmpl.Status = StatusApproved
		tmpls = append(tmpls, tmpl)
	}
	attrs := make([]Attribution, 0, len(base.attributions))
	for _, attr := range base.attributions {
		attr.Status = StatusApproved
		attrs = append(attrs, attr)
	}
	reg, err := NewRegistry(tmpls, attrs, bl)
	if err != nil {
		b.Fatal(err)
	}
	rnd, err := NewRenderer(reg, testConfig())
	if err != nil {
		b.Fatal(err)
	}
	asset, err := NewValue(SlotAssetKey, "USDC:GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")
	if err != nil {
		b.Fatal(err)
	}
	issuer, err := NewValue(SlotAccount, "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF")
	if err != nil {
		b.Fatal(err)
	}
	req := Request{
		TemplateID: "asset.lookalike.v1", Level: signal.Caution,
		AsOf: time.Date(2026, 10, 26, 14, 2, 0, 0, time.UTC), Method: "D-ASSET-LOOKALIKE", RulesetVersion: "2026.10.1",
		Slots: map[string]Value{"known_asset": asset, "known_issuer": issuer},
	}
	if _, err := rnd.Render(req); err != nil {
		b.Fatalf("benchmark render failed: %v", err)
	}
	return rnd, req
}

func BenchmarkRenderTemplate(b *testing.B) {
	rnd, req := benchmarkApprovedRenderer(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := rnd.Render(req); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBlocklistLint(b *testing.B) {
	reg, err := LoadEmbedded()
	if err != nil {
		b.Fatal(err)
	}
	if p := reg.Lint(); len(p) > 0 {
		b.Fatalf("lint problems: %v", p)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if p := reg.Lint(); len(p) > 0 {
			b.Fatalf("lint problems: %v", p)
		}
	}
}
