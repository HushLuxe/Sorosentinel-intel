package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stellar/go-stellar-sdk/strkey"
	"go.yaml.in/yaml/v3"

	"github.com/SoroSentinel/Sorosentinel-intel/schemas"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/pipeline"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/signal"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/snapshot"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/store"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/verdict"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/wording"
)

var (
	testNow  = time.Date(2026, 10, 28, 12, 0, 0, 0, time.UTC)
	testAsOf = time.Date(2026, 10, 28, 9, 30, 15, 123000, time.UTC)
)

// Valid strkeys built from fixed bytes, so checksums are real.
func gKey(b byte) string {
	return strkey.MustEncode(strkey.VersionByteAccountID, bytes.Repeat([]byte{b}, 32))
}

func cKey(b byte) string {
	return strkey.MustEncode(strkey.VersionByteContract, bytes.Repeat([]byte{b}, 32))
}

func mKey(t *testing.T, g string, id uint64) string {
	t.Helper()
	var m strkey.MuxedAccount
	if err := m.SetAccountID(g); err != nil {
		t.Fatal(err)
	}
	m.SetID(id)
	a, err := m.Address()
	if err != nil {
		t.Fatal(err)
	}
	return a
}

var (
	refIssuer  = gKey(1)
	lookIssuer = gKey(2)
	refAsset   = "USDC:" + refIssuer
	lookAsset  = "USDC:" + lookIssuer
)

// fakeStore holds results by "network|type|key" and records the keys asked for.
type fakeStore struct {
	results   map[string]store.LookupResult
	snapshots map[string]store.SnapshotRecord // "network|version"; version 0 = latest
	allowance map[string]store.AllowancePage  // "network|account"
	err       error
	asked     []store.LookupKey
}

func (f *fakeStore) Allowances(ctx context.Context, n entity.Network, owner string) (store.AllowancePage, error) {
	if f.err != nil {
		return store.AllowancePage{}, f.err
	}
	f.asked = append(f.asked, store.LookupKey{Network: n, Type: entity.Account, Key: owner})
	return f.allowance[string(n)+"|"+owner], nil
}

func (f *fakeStore) LookupEntities(ctx context.Context, keys []store.LookupKey) ([]store.LookupResult, error) {
	if f.err != nil {
		return nil, f.err
	}
	f.asked = append(f.asked, keys...)
	out := make([]store.LookupResult, len(keys))
	for i, k := range keys {
		out[i] = f.results[string(k.Network)+"|"+string(k.Type)+"|"+k.Key]
	}
	return out, nil
}

func (f *fakeStore) Snapshot(ctx context.Context, n entity.Network, version uint64) (store.SnapshotRecord, error) {
	if f.err != nil {
		return store.SnapshotRecord{}, f.err
	}
	r, ok := f.snapshots[fmt.Sprintf("%s|%d", n, version)]
	if !ok {
		return store.SnapshotRecord{}, store.ErrNotFound
	}
	return r, nil
}

func payload(t *testing.T, facts ...string) json.RawMessage {
	t.Helper()
	type fact struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	var fs []fact
	for i := 0; i+1 < len(facts); i += 2 {
		fs = append(fs, fact{facts[i], facts[i+1]})
	}
	b, err := json.Marshal(map[string]any{"entity": "x", "max_level": "suspicious", "facts": fs})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// lookalikeResult is a suspicious verdict on lookAsset backed by look-alike
// and home-domain evidence, shaped like what internal/pipeline stores.
func lookalikeResult(t *testing.T) store.LookupResult {
	return store.LookupResult{
		Verdict: &verdict.Verdict{
			ID: 7, EntityID: 3, Level: signal.Suspicious, Status: verdict.Active, Category: "lookalike_asset",
			RuleID: verdict.RuleAutomated, DecidedBy: "analyst-internal-7", RulesetVersion: verdict.V1.Version,
			AsOf: testAsOf, EvidenceIDs: []int64{11, 12},
		},
		Evidence: []store.LookupEvidence{
			{ID: 12, Detector: "D-HOMEDOMAIN-MISMATCH", ObservedAt: testAsOf, Payload: payload(t,
				"asset", lookAsset, "issuer", lookIssuer, "home_domain", "issuer.example",
				"toml_url", "https://issuer.example/.well-known/stellar.toml", "reason", "asset_not_listed")},
			{ID: 11, Detector: "D-ASSET-LOOKALIKE", ObservedAt: testAsOf.Add(-time.Minute), Payload: payload(t,
				"asset", lookAsset, "code", "USDC", "issuer", lookIssuer, "reference_code", "USDC",
				"match", "exact", "known_issuer_count", "1", "known_assets", refAsset)},
		},
	}
}

func newServer(t *testing.T, st Store, dir string, rnd *wording.Renderer) http.Handler {
	t.Helper()
	if rnd == nil {
		reg, err := wording.LoadEmbedded()
		if err != nil {
			t.Fatal(err)
		}
		if rnd, err = wording.NewRenderer(reg, testRenderConfig); err != nil {
			t.Fatal(err)
		}
	}
	if dir == "" {
		dir = t.TempDir()
	}
	s, err := New(Config{Store: st, Renderer: rnd, SnapshotDir: dir, Now: func() time.Time { return testNow }})
	if err != nil {
		t.Fatal(err)
	}
	return s.Handler()
}

var testRenderConfig = wording.Config{MethodologyURL: "https://sorosentinel.invalid/m", ReviewURL: "https://sorosentinel.invalid/r"}

func do(t *testing.T, h http.Handler, method, target, contentType string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, bytes.NewReader(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func entityPath(typ, key, network string) string {
	return "/v1/entities/" + typ + "/" + url.PathEscape(key) + "?network=" + network
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	dec := json.NewDecoder(rec.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("decode %T: %v", v, err)
	}
	return v
}

func errorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	return decode[errorBody](t, rec).Error.Code
}

func TestKnownEntityCautionWithFacts(t *testing.T) {
	st := &fakeStore{results: map[string]store.LookupResult{"testnet|asset|" + lookAsset: lookalikeResult(t)}}
	rec := do(t, newServer(t, st, "", nil), "GET", entityPath("asset", lookAsset, "testnet"), "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	raw := rec.Body.String()
	got := decode[EntitySignal](t, rec)
	if got.SignalLevel != signal.Caution {
		t.Errorf("signal_level = %s, want caution", got.SignalLevel)
	}
	if got.Entity != (Entity{Network: "testnet", Type: "asset", Key: lookAsset}) {
		t.Errorf("entity = %+v", got.Entity)
	}
	if got.AsOf != "2026-10-28T09:30:15Z" || got.RulesetVersion != verdict.V1.Version {
		t.Errorf("as_of %q ruleset %q", got.AsOf, got.RulesetVersion)
	}
	if got.Disputed == nil || *got.Disputed {
		t.Errorf("disputed = %v, want false", got.Disputed)
	}
	want := map[string]string{
		"known_asset": refAsset, "known_issuer": refIssuer,
		"issuer": lookIssuer, "asset": lookAsset, "home_domain": "issuer.example",
		"as_of": "2026-10-28T09:30:15Z",
	}
	if fmt.Sprint(got.Facts) != fmt.Sprint(want) {
		t.Errorf("facts = %v\nwant    %v", got.Facts, want)
	}
	// Every shipped template is a draft: rendering fails closed.
	if got.Statements == nil || len(got.Statements) != 0 {
		t.Errorf("statements = %v, want empty array", got.Statements)
	}
	if !strings.Contains(raw, `"statements":[]`) {
		t.Error("statements must serialize as [] (required by the schema)")
	}
}

func TestUnknownEntityNoSignals(t *testing.T) {
	st := &fakeStore{}
	rec := do(t, newServer(t, st, "", nil), "GET", entityPath("account", gKey(9), "public"), "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	got := decode[EntitySignal](t, rec)
	if got.SignalLevel != signal.NoSignals || got.AsOf != "2026-10-28T12:00:00Z" {
		t.Errorf("got %+v", got)
	}
	if len(got.Facts) != 0 || len(got.Statements) != 0 || got.Disputed != nil || got.RulesetVersion != "" {
		t.Errorf("unknown entity must carry no facts or verdict fields: %+v", got)
	}
}

func TestNoActiveVerdictLevelsMapToPublicNames(t *testing.T) {
	for internal, public := range map[signal.Internal]signal.Public{
		signal.Benign: signal.Consistent, signal.Unknown: signal.NoSignals,
		signal.Suspicious: signal.Caution, signal.Malicious: signal.HighCaution,
	} {
		res := lookalikeResult(t)
		res.Verdict.Level = internal
		st := &fakeStore{results: map[string]store.LookupResult{"testnet|asset|" + lookAsset: res}}
		rec := do(t, newServer(t, st, "", nil), "GET", entityPath("asset", lookAsset, "testnet"), "", nil)
		if got := decode[EntitySignal](t, rec); got.SignalLevel != public {
			t.Errorf("%s -> %s, want %s", internal, got.SignalLevel, public)
		}
	}
}

func TestUnmappedLevelFailsLoud(t *testing.T) {
	res := lookalikeResult(t)
	res.Verdict.Level = "corrupt"
	st := &fakeStore{results: map[string]store.LookupResult{"testnet|asset|" + lookAsset: res}}
	rec := do(t, newServer(t, st, "", nil), "GET", entityPath("asset", lookAsset, "testnet"), "", nil)
	if rec.Code != http.StatusInternalServerError || errorCode(t, rec) != codeInternal {
		t.Fatalf("status %d", rec.Code)
	}
}

func TestStoreErrorsAreNeverNoSignals(t *testing.T) {
	for err, want := range map[error]int{
		errors.New("connection refused"):                  http.StatusInternalServerError,
		fmt.Errorf("query: %w", context.DeadlineExceeded): http.StatusServiceUnavailable,
	} {
		st := &fakeStore{err: err}
		rec := do(t, newServer(t, st, "", nil), "GET", entityPath("account", gKey(9), "public"), "", nil)
		if rec.Code != want || strings.Contains(rec.Body.String(), "no_signals") {
			t.Errorf("%v: status %d body %s", err, rec.Code, rec.Body)
		}
	}
}

// Response bytes never contain internal levels or internal verdict fields,
// whatever the internal state.
func TestResponsesCarryNoInternalVocabulary(t *testing.T) {
	forbidden := []string{"benign", "suspicious", "malicious", `"unknown"`, "safe",
		"rule_id", "R-AUTOMATED", "lookalike_asset", "category", "evidence_ids", "decided_by",
		"analyst-internal-7", "reason", "asset_not_listed", "toml_url", "max_level", "status"}
	for _, lvl := range []signal.Internal{signal.Benign, signal.Unknown, signal.Suspicious, signal.Malicious} {
		for _, disputed := range []bool{false, true} {
			res := lookalikeResult(t)
			res.Verdict.Level, res.Verdict.Disputed = lvl, disputed
			st := &fakeStore{results: map[string]store.LookupResult{"testnet|asset|" + lookAsset: res}}
			h := newServer(t, st, "", approvedRenderer(t))
			single := do(t, h, "GET", entityPath("asset", lookAsset, "testnet"), "", nil).Body.String()
			batch := do(t, h, "POST", "/v1/entities:batchGet", "application/json",
				batchBody(t, Entity{"testnet", "asset", lookAsset}, Entity{"public", "account", gKey(9)})).Body.String()
			for _, body := range []string{single, batch} {
				for _, term := range forbidden {
					if strings.Contains(strings.ToLower(body), strings.ToLower(term)) {
						t.Errorf("level %s disputed %v: response contains %q: %s", lvl, disputed, term, body)
					}
				}
			}
		}
	}
}

func TestMuxedAccountIsNormalized(t *testing.T) {
	g := gKey(5)
	st := &fakeStore{}
	rec := do(t, newServer(t, st, "", nil), "GET", entityPath("account", mKey(t, g, 42), "testnet"), "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if got := decode[EntitySignal](t, rec); got.Entity.Key != g {
		t.Errorf("entity key = %s, want %s", got.Entity.Key, g)
	}
	if len(st.asked) != 1 || st.asked[0].Key != g {
		t.Errorf("store asked for %+v", st.asked)
	}
}

func TestInvalidInputIsRejectedWithoutReflection(t *testing.T) {
	g := gKey(5)
	badChecksum := g[:55] + map[bool]string{true: "A", false: "B"}[g[55] != 'A']
	muxed := mKey(t, g, 1)
	cases := []struct {
		name, path, code string
	}{
		{"unknown network", entityPath("account", g, "futurenet"), "unknown_network"},
		{"missing network", "/v1/entities/account/" + g, "unknown_network"},
		{"repeated network", entityPath("account", g, "public") + "&network=testnet", codeInvalidQuery},
		{"bad query", "/v1/entities/account/" + g + "?network=%zz", codeInvalidQuery},
		{"unknown type", entityPath("liquidity_pool", g, "public"), "unknown_type"},
		{"bad checksum", entityPath("account", badChecksum, "public"), "invalid_key"},
		{"lowercase account", entityPath("account", strings.ToLower(g), "public"), "invalid_key"},
		{"corrupt muxed", entityPath("account", muxed[:len(muxed)-1]+"A", "public"), "invalid_key"},
		{"muxed issuer", entityPath("asset", "USDC:"+muxed, "public"), "muxed_not_normalized"},
		{"contract checksum", entityPath("contract", cKey(3)[:55]+"Q", "public"), "invalid_key"},
		{"asset code too long", entityPath("asset", "ABCDEFGHIJKLM:"+g, "public"), "invalid_key"},
		{"non-ascii domain", entityPath("domain", "exämple.com", "public"), "non_ascii"},
		{"bidi domain", entityPath("domain", "example‮.com", "public"), "non_ascii"},
		{"slash in id", "/v1/entities/domain/" + "a%2Fb.com?network=public", "invalid_key"},
		{"oversized key", entityPath("domain", strings.Repeat("a", 400)+".com", "public"), "invalid_key"},
		{"script", entityPath("domain", "<script>alert(1)</script>", "public"), "invalid_key"},
	}
	h := newServer(t, &fakeStore{}, "", nil)
	for _, c := range cases {
		rec := do(t, h, "GET", c.path, "", nil)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d", c.name, rec.Code)
			continue
		}
		body := rec.Body.String()
		if got := errorCode(t, rec); got != c.code {
			t.Errorf("%s: code %q, want %q", c.name, got, c.code)
		}
		for _, echo := range []string{g, "futurenet", "liquidity_pool", "script", "ABCDEFGHIJKLM", "exämple"} {
			if strings.Contains(body, echo) {
				t.Errorf("%s: error body reflects input %q", c.name, echo)
			}
		}
	}
	// The contract case above must fail on the checksum, not the shape.
	if _, err := entity.NormalizeKey(entity.Contract, cKey(3)[:55]+"Q"); err != nil {
		t.Fatalf("contract fixture should be well-shaped: %v", err)
	}
}

func TestGetEntityValidationErrors(t *testing.T) {
	g := gKey(5)
	badChecksum := g[:55] + map[bool]string{true: "A", false: "B"}[g[55] != 'A']
	overlong := strings.Repeat("A", 400)
	cases := []struct {
		name, path, code, echo string
	}{
		{"unknown type", entityPath("liquidity_pool", g, "public"), string(entity.ErrUnknownType), "liquidity_pool"},
		{"empty id", "/v1/entities/account/?network=public", string(entity.ErrInvalidKey), ""},
		{"path traversal", "/v1/entities/account/..%2F..%2Fetc%2Fpasswd?network=public", string(entity.ErrInvalidKey), "passwd"},
		{"overlong id", entityPath("account", g+overlong, "public"), string(entity.ErrInvalidKey), overlong},
		{"invalid strkey", entityPath("account", badChecksum, "public"), string(entity.ErrInvalidKey), badChecksum},
	}
	h := newServer(t, &fakeStore{}, "", nil)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := do(t, h, "GET", c.path, "", nil)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status %d, want 400: %s", rec.Code, rec.Body)
			}
			e := decode[errorBody](t, rec).Error
			if e.Code != c.code {
				t.Errorf("code %q, want %q", e.Code, c.code)
			}
			if e.Message != errorCatalog[c.code] {
				t.Errorf("message %q, want the catalog message %q", e.Message, errorCatalog[c.code])
			}
			raw := rec.Body.String()
			if c.echo != "" && strings.Contains(raw, c.echo) {
				t.Errorf("error body reflects input %q: %s", c.echo, raw)
			}
			for _, stack := range []string{"goroutine", "runtime.", ".go:"} {
				if strings.Contains(raw, stack) {
					t.Errorf("error body contains a stack trace marker %q: %s", stack, raw)
				}
			}
		})
	}
}

func batchBody(t *testing.T, es ...Entity) []byte {
	t.Helper()
	b, err := json.Marshal(batchRequest{Entities: es})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestBatchReturnsResultsInRequestOrder(t *testing.T) {
	st := &fakeStore{results: map[string]store.LookupResult{"testnet|asset|" + lookAsset: lookalikeResult(t)}}
	g := gKey(5)
	body := batchBody(t,
		Entity{"public", "account", g},
		Entity{"testnet", "asset", lookAsset},
		Entity{"testnet", "account", mKey(t, g, 7)},
		Entity{"testnet", "asset", lookAsset},
		Entity{"public", "domain", "Example.COM."},
	)
	rec := do(t, newServer(t, st, "", nil), "POST", "/v1/entities:batchGet", "application/json; charset=utf-8", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	got := decode[batchResponse](t, rec).Results
	want := []struct {
		key   string
		level signal.Public
	}{
		{g, signal.NoSignals}, {lookAsset, signal.Caution}, {g, signal.NoSignals},
		{lookAsset, signal.Caution}, {"example.com", signal.NoSignals},
	}
	if len(got) != len(want) {
		t.Fatalf("%d results, want %d", len(got), len(want))
	}
	for i, w := range want {
		if got[i].Entity.Key != w.key || got[i].SignalLevel != w.level {
			t.Errorf("result %d = %s %s, want %s %s", i, got[i].Entity.Key, got[i].SignalLevel, w.key, w.level)
		}
	}
}

func TestBatchLimits(t *testing.T) {
	g := gKey(5)
	many := func(n int) []byte {
		es := make([]Entity, n)
		for i := range es {
			es[i] = Entity{"public", "account", g}
		}
		return batchBody(t, es...)
	}
	cases := []struct {
		name, contentType string
		body              []byte
		status            int
		code              string
	}{
		{"100 entities", "application/json", many(100), http.StatusOK, ""},
		{"101 entities", "application/json", many(101), http.StatusBadRequest, codeTooManyEntities},
		{"empty list", "application/json", []byte(`{"entities":[]}`), http.StatusBadRequest, codeInvalidBody},
		{"null list", "application/json", []byte(`{"entities":null}`), http.StatusBadRequest, codeInvalidBody},
		{"no body", "application/json", nil, http.StatusBadRequest, codeInvalidBody},
		{"unknown field", "application/json", []byte(`{"entities":[{"network":"public","type":"account","key":"` + g + `","level":"x"}]}`), http.StatusBadRequest, codeInvalidBody},
		{"trailing data", "application/json", append(many(1), []byte(`{}`)...), http.StatusBadRequest, codeInvalidBody},
		{"oversized body", "application/json", []byte(`{"entities":[` + strings.Repeat(" ", MaxBodyBytes) + `]}`), http.StatusRequestEntityTooLarge, codeBodyTooLarge},
		{"wrong media type", "text/plain", many(1), http.StatusUnsupportedMediaType, codeUnsupportedMedia},
		{"no media type", "", many(1), http.StatusUnsupportedMediaType, codeUnsupportedMedia},
		{"invalid entity", "application/json", batchBody(t, Entity{"public", "account", g}, Entity{"public", "account", "M123"}), http.StatusBadRequest, "invalid_key"},
		{"unknown network", "application/json", batchBody(t, Entity{"pubnet", "account", g}), http.StatusBadRequest, "unknown_network"},
	}
	for _, c := range cases {
		st := &fakeStore{}
		rec := do(t, newServer(t, st, "", nil), "POST", "/v1/entities:batchGet", c.contentType, c.body)
		if rec.Code != c.status {
			t.Errorf("%s: status %d, want %d (%s)", c.name, rec.Code, c.status, rec.Body)
			continue
		}
		if c.code != "" {
			if got := errorCode(t, rec); got != c.code {
				t.Errorf("%s: code %q, want %q", c.name, got, c.code)
			}
			if len(st.asked) != 0 {
				t.Errorf("%s: store was queried for a rejected request", c.name)
			}
		}
	}
}

func TestBatchGetCapAndDeduplication(t *testing.T) {
	g := gKey(5)
	muxed := mKey(t, g, 7)

	// Above the cap the request is rejected before any store work happens.
	over := make([]Entity, MaxBatch+1)
	for i := range over {
		over[i] = Entity{"public", "account", g}
	}
	st := &fakeStore{}
	rec := do(t, newServer(t, st, "", nil), "POST", "/v1/entities:batchGet", "application/json", batchBody(t, over...))
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != codeTooManyEntities {
		t.Fatalf("over-cap: status %d body %s", rec.Code, rec.Body)
	}
	if len(st.asked) != 0 {
		t.Errorf("over-cap batch reached the store: %+v", st.asked)
	}

	// An empty batch is rejected (OpenAPI minItems: 1).
	rec = do(t, newServer(t, &fakeStore{}, "", nil), "POST", "/v1/entities:batchGet", "application/json", []byte(`{"entities":[]}`))
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != codeInvalidBody {
		t.Fatalf("empty: status %d body %s", rec.Code, rec.Body)
	}

	// Duplicate keys — the same account twice and once again as a muxed M...
	// form — are one distinct key for the store, while the response keeps one
	// entry per requested entity, in request order.
	st = &fakeStore{results: map[string]store.LookupResult{"public|account|" + g: {}}}
	rec = do(t, newServer(t, st, "", nil), "POST", "/v1/entities:batchGet", "application/json", batchBody(t,
		Entity{"public", "account", g},
		Entity{"public", "account", muxed},
		Entity{"public", "account", g},
	))
	if rec.Code != http.StatusOK {
		t.Fatalf("dedup: status %d body %s", rec.Code, rec.Body)
	}
	got := decode[batchResponse](t, rec).Results
	if len(got) != 3 {
		t.Fatalf("dedup: %d results, want 3 (one per requested entity)", len(got))
	}
	for i, res := range got {
		if res.Entity.Key != g {
			t.Errorf("result %d key %q, want %q", i, res.Entity.Key, g)
		}
	}
	want := store.LookupKey{Network: entity.Public, Type: entity.Account, Key: g}
	if len(st.asked) != 1 || st.asked[0] != want {
		t.Errorf("dedup: store asked %+v, want a single key %+v", st.asked, want)
	}
}

func TestRoutingErrorsAreJSONWithSecurityHeaders(t *testing.T) {
	h := newServer(t, &fakeStore{}, "", nil)
	cases := []struct {
		method, path string
		status       int
		code         string
	}{
		{"GET", "/v1/nope", http.StatusNotFound, codeNotFound},
		{"GET", "/", http.StatusNotFound, codeNotFound},
		{"POST", entityPath("account", gKey(5), "public"), http.StatusMethodNotAllowed, codeMethodNotAllowed},
		{"GET", "/v1/entities:batchGet", http.StatusMethodNotAllowed, codeMethodNotAllowed},
		{"DELETE", "/v1/snapshots/latest?network=public", http.StatusMethodNotAllowed, codeMethodNotAllowed},
	}
	for _, c := range cases {
		rec := do(t, h, c.method, c.path, "application/json", nil)
		if rec.Code != c.status || errorCode(t, rec) != c.code {
			t.Errorf("%s %s: %d", c.method, c.path, rec.Code)
		}
		for k, v := range map[string]string{
			"Content-Type":           "application/json; charset=utf-8",
			"X-Content-Type-Options": "nosniff",
			"Cache-Control":          "no-store",
			"X-Frame-Options":        "DENY",
		} {
			if got := rec.Header().Get(k); got != v {
				t.Errorf("%s %s: %s = %q, want %q", c.method, c.path, k, got, v)
			}
		}
	}
}

func TestPanicIsInternalErrorAndNotLogged(t *testing.T) {
	var logs bytes.Buffer
	reg, _ := wording.LoadEmbedded()
	rnd, _ := wording.NewRenderer(reg, testRenderConfig)
	s, err := New(Config{Store: panicStore{&fakeStore{}}, Renderer: rnd, SnapshotDir: t.TempDir(),
		Log: slogTo(&logs)})
	if err != nil {
		t.Fatal(err)
	}
	g := gKey(5)
	rec := do(t, s.Handler(), "GET", entityPath("account", g, "public"), "", nil)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status %d", rec.Code)
	}
	if strings.Contains(logs.String(), g) || strings.Contains(logs.String(), "secret-panic-value") {
		t.Errorf("logs contain request data: %s", logs.String())
	}
	if !strings.Contains(logs.String(), `"route":"/v1/entities/{type}/{id}"`) {
		t.Errorf("access log should name the route pattern: %s", logs.String())
	}
}

// TestLogsCarryNoRequestData covers intel #54's third acceptance criterion at the
// API boundary: the log describes the route, never what the client asked about.
// Every way a client can supply a string is loaded with something recognisable,
// and the run is repeated against a failing store so the error line is checked
// too, not only the access line. An address in a log is an address in a search
// index, a ticket, or someone's terminal scrollback (AGENTS.md §6).
func TestLogsCarryNoRequestData(t *testing.T) {
	addr := gKey(7)
	contract := cKey(8)
	muxed := mKey(t, addr, 4242)
	domain := "give-us-your-secret-keys.example"
	asset := "USD1:" + addr
	blob := base64.StdEncoding.EncodeToString([]byte("an-enum-encoding-of-a-transaction-envelope"))

	cases := []struct {
		method, target string
		body           string
	}{
		{"GET", entityPath("account", addr, "public"), ""},
		{"GET", entityPath("account", muxed, "public"), ""},
		{"GET", entityPath("contract", contract, "public"), ""},
		{"GET", entityPath("asset", asset, "public"), ""},
		{"GET", "/v1/entities/account/" + addr + "?network=" + domain, ""},
		{"GET", "/v1/snapshots/latest?network=public&cursor=" + blob, ""},
		{"GET", "/v1/snapshots/4294967296?network=public&cursor=" + blob, ""},
		{"GET", "/v1/entities/account/..%2F..%2Fetc%2Fpasswd?network=public", ""},
		{"GET", "/v1/entities/account/" + strings.Repeat("A", 4096) + "?network=public", ""},
		{"POST", "/v1/entities:batchGet", `{"keys":[{"network":"public","type":"account","key":"` + addr + `"}]}`},
		{"POST", "/v1/entities:batchGet", blob},
	}
	for _, failing := range []bool{false, true} {
		var logs bytes.Buffer
		reg, _ := wording.LoadEmbedded()
		rnd, _ := wording.NewRenderer(reg, testRenderConfig)
		st := &fakeStore{results: map[string]store.LookupResult{}, snapshots: map[string]store.SnapshotRecord{}}
		if failing {
			st.err = errors.New("store: connection reset by peer")
		}
		s, err := New(Config{Store: st, Renderer: rnd, SnapshotDir: t.TempDir(), Log: slogTo(&logs)})
		if err != nil {
			t.Fatal(err)
		}
		h := s.Handler()
		for _, c := range cases {
			rec := do(t, h, c.method, c.target, "application/json", []byte(c.body))
			if rec.Code >= 500 && !failing {
				t.Errorf("%s %s: status %d with a working store", c.method, c.target, rec.Code)
			}
		}
		text := logs.String()
		for _, hostile := range []string{addr, muxed, contract, asset, domain, blob} {
			if strings.Contains(text, hostile) {
				t.Errorf("store failing=%v: a log line contains request data %q\n%s", failing, hostile, text)
			}
		}
		// Positive controls, so the absence above is about the code and not about
		// a run that logged nothing at all.
		for _, want := range []string{`"route":"/v1/entities/{type}/{id}"`, `"route":"/v1/snapshots/{version}"`, `"route":"/v1/entities:batchGet"`} {
			if !strings.Contains(text, want) {
				t.Errorf("store failing=%v: no access line for %s\n%s", failing, want, text)
			}
		}
		if failing && !strings.Contains(text, "store read failed") {
			t.Errorf("a store failure logged no error line: %s", text)
		}
	}
}

type panicStore struct{ *fakeStore }

func (panicStore) LookupEntities(context.Context, []store.LookupKey) ([]store.LookupResult, error) {
	panic("secret-panic-value")
}

// --- snapshots ---

type snapFixture struct {
	dir string
	st  *fakeStore
	raw map[uint64][]byte
}

func writeSnapshots(t *testing.T, n entity.Network, versions ...uint64) snapFixture {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := snapshot.NewEd25519Signer("intel-test-1", priv)
	if err != nil {
		t.Fatal(err)
	}
	f := snapFixture{dir: t.TempDir(), st: &fakeStore{snapshots: map[string]store.SnapshotRecord{}}, raw: map[uint64][]byte{}}
	for _, v := range versions {
		gen := testNow.Add(time.Duration(v) * time.Minute)
		s, err := snapshot.Build(snapshot.Input{Network: n, Version: v, GeneratedAt: gen, RulesetVersion: verdict.V1.Version,
			Entities: []snapshot.Entity{{Type: entity.Asset, Key: lookAsset}}}, signer)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(s)
		body = append(body, '\n')
		name := pipeline.VersionedName(n, v)
		if err := os.WriteFile(filepath.Join(f.dir, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
		sig, _ := base64.StdEncoding.DecodeString(s.Signature)
		rec := store.SnapshotRecord{Network: n, Version: v, GeneratedAt: gen, RulesetVersion: verdict.V1.Version,
			EntryCount: len(s.Entries), ObjectKey: name, SigningKeyID: s.KeyID, Signature: sig}
		f.st.snapshots[fmt.Sprintf("%s|%d", n, v)] = rec
		f.st.snapshots[fmt.Sprintf("%s|0", n)] = rec
		f.raw[v] = body
	}
	return f
}

func TestSnapshotLatestAndVersionAreServedVerbatim(t *testing.T) {
	f := writeSnapshots(t, entity.Testnet, 1, 2)
	h := newServer(t, f.st, f.dir, nil)
	for _, c := range []struct {
		path  string
		want  uint64
		cache string
	}{
		{"/v1/snapshots/latest?network=testnet", 2, "public, max-age=60"},
		{"/v1/snapshots/1?network=testnet", 1, "public, max-age=31536000, immutable"},
		{"/v1/snapshots/2?network=testnet", 2, "public, max-age=31536000, immutable"},
	} {
		for range 2 { // second request comes from the cache
			rec := do(t, h, "GET", c.path, "", nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s: status %d %s", c.path, rec.Code, rec.Body)
			}
			if !bytes.Equal(rec.Body.Bytes(), f.raw[c.want]) {
				t.Errorf("%s: body is not the published file", c.path)
			}
			if rec.Header().Get("Cache-Control") != c.cache || rec.Header().Get("Content-Type") != "application/json; charset=utf-8" {
				t.Errorf("%s: headers %v", c.path, rec.Header())
			}
		}
	}
}

func TestSnapshotErrors(t *testing.T) {
	f := writeSnapshots(t, entity.Testnet, 1)
	h := newServer(t, f.st, f.dir, nil)
	cases := []struct {
		path   string
		status int
		code   string
	}{
		{"/v1/snapshots/latest?network=public", http.StatusNotFound, codeNotFound},
		{"/v1/snapshots/9?network=testnet", http.StatusNotFound, codeNotFound},
		{"/v1/snapshots/latest", http.StatusBadRequest, "unknown_network"},
		{"/v1/snapshots/1?network=futurenet", http.StatusBadRequest, "unknown_network"},
		{"/v1/snapshots/0?network=testnet", http.StatusBadRequest, codeInvalidVersion},
		{"/v1/snapshots/01?network=testnet", http.StatusBadRequest, codeInvalidVersion},
		{"/v1/snapshots/-1?network=testnet", http.StatusBadRequest, codeInvalidVersion},
		{"/v1/snapshots/1e3?network=testnet", http.StatusBadRequest, codeInvalidVersion},
		{"/v1/snapshots/+1?network=testnet", http.StatusBadRequest, codeInvalidVersion},
		{"/v1/snapshots/99999999999999999999?network=testnet", http.StatusBadRequest, codeInvalidVersion},
		{"/v1/snapshots/9223372036854775808?network=testnet", http.StatusBadRequest, codeInvalidVersion},
		{"/v1/snapshots/..%2F..%2Fetc?network=testnet", http.StatusBadRequest, codeInvalidVersion},
	}
	for _, c := range cases {
		rec := do(t, h, "GET", c.path, "", nil)
		if rec.Code != c.status || errorCode(t, rec) != c.code {
			t.Errorf("%s: %d %s", c.path, rec.Code, rec.Body)
		}
	}
}

// A recorded snapshot whose file is missing, altered or misnamed is never served.
func TestSnapshotFileMustMatchItsRecord(t *testing.T) {
	cases := map[string]func(f snapFixture){
		"missing file": func(f snapFixture) {
			os.Remove(filepath.Join(f.dir, pipeline.VersionedName(entity.Testnet, 1)))
		},
		"other signature": func(f snapFixture) {
			r := f.st.snapshots["testnet|1"]
			r.Signature = bytes.Repeat([]byte{1}, 64)
			f.st.snapshots["testnet|1"] = r
		},
		"altered entries": func(f snapFixture) {
			p := filepath.Join(f.dir, pipeline.VersionedName(entity.Testnet, 1))
			b, _ := os.ReadFile(p)
			os.WriteFile(p, bytes.Replace(b, []byte(`"entries":["`), []byte(`"entries":["00000000000000000000000000000000","`), 1), 0o644)
		},
		"extra field": func(f snapFixture) {
			p := filepath.Join(f.dir, pipeline.VersionedName(entity.Testnet, 1))
			b, _ := os.ReadFile(p)
			os.WriteFile(p, bytes.Replace(b, []byte(`{`), []byte(`{"note":"x",`), 1), 0o644)
		},
		"object key elsewhere": func(f snapFixture) {
			r := f.st.snapshots["testnet|1"]
			r.ObjectKey = "../../etc/passwd"
			f.st.snapshots["testnet|1"] = r
		},
		"other ruleset": func(f snapFixture) {
			r := f.st.snapshots["testnet|1"]
			r.RulesetVersion = "2027.01.1"
			f.st.snapshots["testnet|1"] = r
		},
	}
	for name, breakIt := range cases {
		f := writeSnapshots(t, entity.Testnet, 1)
		breakIt(f)
		var logs bytes.Buffer
		reg, _ := wording.LoadEmbedded()
		rnd, _ := wording.NewRenderer(reg, testRenderConfig)
		s, _ := New(Config{Store: f.st, Renderer: rnd, SnapshotDir: f.dir, Log: slogTo(&logs)})
		rec := do(t, s.Handler(), "GET", "/v1/snapshots/1?network=testnet", "", nil)
		if rec.Code != http.StatusServiceUnavailable || errorCode(t, rec) != codeUnavailable {
			t.Errorf("%s: status %d", name, rec.Code)
		}
		if !strings.Contains(logs.String(), `"alert":true`) {
			t.Errorf("%s: no alert logged", name)
		}
	}
}

func TestAPICORSPolicy(t *testing.T) {
	reg, _ := wording.LoadEmbedded()
	rnd, _ := wording.NewRenderer(reg, testRenderConfig)
	allowed := "https://playground.example"
	s, err := New(Config{Store: &fakeStore{}, Renderer: rnd, SnapshotDir: t.TempDir(),
		AllowedOrigins: []string{allowed}})
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	target := "/v1/entities/account/" + gKey(5) + "?network=public"

	preflight := func(origin string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodOptions, target, nil)
		req.Header.Set("Origin", origin)
		req.Header.Set("Access-Control-Request-Method", http.MethodGet)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	rec := preflight(allowed)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("allowed preflight status %d, want 204", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != allowed {
		t.Errorf("preflight Allow-Origin = %q, want %q", got, allowed)
	}
	if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Errorf("preflight Allow-Credentials = %q, want true", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Methods"); got != "GET, POST" {
		t.Errorf("preflight Allow-Methods = %q", got)
	}
	for _, v := range rec.Header().Values("Vary") {
		if v == "*" {
			t.Error("Vary must name the request headers, not *")
		}
	}

	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.Header.Set("Origin", allowed)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status %d: %s", rec.Code, rec.Body)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != allowed {
		t.Errorf("GET Allow-Origin = %q, want %q", got, allowed)
	}
	if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Errorf("GET Allow-Credentials = %q, want true", got)
	}
	for _, origin := range []string{"https://evil.example", "*", "null"} {
		for _, r := range []*httptest.ResponseRecorder{preflight(origin)} {
			if got := r.Header().Get("Access-Control-Allow-Origin"); got != "" {
				t.Errorf("origin %q: Allow-Origin = %q, want none", origin, got)
			}
			if got := r.Header().Get("Access-Control-Allow-Credentials"); got != "" {
				t.Errorf("origin %q: Allow-Credentials = %q, want none", origin, got)
			}
		}
		getReq := httptest.NewRequest(http.MethodGet, target, nil)
		getReq.Header.Set("Origin", origin)
		getRec := httptest.NewRecorder()
		h.ServeHTTP(getRec, getReq)
		if got := getRec.Header().Get("Access-Control-Allow-Origin"); got != "" || got == "*" {
			t.Errorf("origin %q: Allow-Origin = %q, want none", origin, got)
		}
		if got := getRec.Header().Get("Access-Control-Allow-Credentials"); got != "" {
			t.Errorf("origin %q: Allow-Credentials = %q, want none", origin, got)
		}
	}
	if _, err := New(Config{Store: &fakeStore{}, Renderer: rnd, SnapshotDir: t.TempDir(),
		AllowedOrigins: []string{"*"}}); err == nil {
		t.Error("wildcard CORS origin must be rejected")
	}
}

type slowStore struct {
	*fakeStore
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (s *slowStore) Allowances(ctx context.Context, n entity.Network, owner string) (store.AllowancePage, error) {
	s.once.Do(func() { close(s.entered) })
	select {
	case <-s.release:
	case <-ctx.Done():
		return store.AllowancePage{}, ctx.Err()
	}
	return s.fakeStore.Allowances(ctx, n, owner)
}

func TestAPIGracefulShutdown(t *testing.T) {
	reg, _ := wording.LoadEmbedded()
	rnd, _ := wording.NewRenderer(reg, testRenderConfig)
	st := &slowStore{fakeStore: &fakeStore{}, entered: make(chan struct{}), release: make(chan struct{})}
	s, err := New(Config{Store: st, Renderer: rnd, SnapshotDir: t.TempDir(), RequestTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	hs := HTTPServer("127.0.0.1:0", s.Handler(), slogTo(io.Discard))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- hs.Serve(ln) }()
	base := "http://" + ln.Addr().String()
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}

	type response struct {
		code int
		err  error
	}
	slowDone := make(chan response, 1)
	go func() {
		resp, err := client.Get(base + allowancesPath(gKey(9), ""))
		if err != nil {
			slowDone <- response{err: err}
			return
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		slowDone <- response{code: resp.StatusCode}
	}()
	select {
	case <-st.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("slow request never reached the handler")
	}

	shutdownDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		shutdownDone <- hs.Shutdown(ctx)
	}()
	time.Sleep(50 * time.Millisecond) // let Shutdown close the listener while the request is active
	close(st.release)
	got := <-slowDone
	if got.err != nil || got.code != http.StatusOK {
		t.Fatalf("in-flight request after shutdown = code %d err %v, want 200", got.code, got.err)
	}
	if err := <-shutdownDone; err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if err := <-serveErr; !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("Serve returned %v, want http.ErrServerClosed", err)
	}
	if _, err := client.Get(base + allowancesPath(gKey(9), "")); err == nil {
		t.Fatal("request after shutdown must fail cleanly")
	}
}

func TestHTTPServerHasTimeouts(t *testing.T) {
	hs := HTTPServer(":0", http.NotFoundHandler(), slogTo(io.Discard))
	if hs.ReadHeaderTimeout <= 0 || hs.ReadTimeout <= 0 || hs.WriteTimeout <= 0 || hs.IdleTimeout <= 0 || hs.MaxHeaderBytes <= 0 {
		t.Errorf("server timeouts must all be set: %+v", hs)
	}
}

func TestRateLimiting(t *testing.T) {
	reg, _ := wording.LoadEmbedded()
	rnd, _ := wording.NewRenderer(reg, testRenderConfig)
	st := &fakeStore{results: map[string]store.LookupResult{}}
	dir := t.TempDir()

	s, err := New(Config{
		Store:       st,
		Renderer:    rnd,
		SnapshotDir: dir,
		RateLimit:   2.0,
		BurstLimit:  3,
	})
	if err != nil {
		t.Fatal(err)
	}

	h := s.Handler()

	for i := 0; i < 3; i++ {
		req := httptest.NewRequest("GET", "/v1/entities/account/"+gKey(1)+"?network=public", nil)
		req.RemoteAddr = "192.0.2.1:12345"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			t.Fatalf("request %d should have been allowed under burst limit", i+1)
		}
	}

	req := httptest.NewRequest("GET", "/v1/entities/account/"+gKey(1)+"?network=public", nil)
	req.RemoteAddr = "192.0.2.1:12345"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("request 4 should be 429 rate limited, got %d", rec.Code)
	}
	if rec.Header().Get("Retry-After") != "1" {
		t.Errorf("expected Retry-After: 1, got %q", rec.Header().Get("Retry-After"))
	}
	if errorCode(t, rec) != codeRateLimited {
		t.Errorf("expected error %q, got %q", codeRateLimited, errorCode(t, rec))
	}

	reqOther := httptest.NewRequest("GET", "/v1/entities/account/"+gKey(1)+"?network=public", nil)
	reqOther.RemoteAddr = "192.0.2.2:54321"
	recOther := httptest.NewRecorder()
	h.ServeHTTP(recOther, reqOther)
	if recOther.Code == http.StatusTooManyRequests {
		t.Fatalf("different IP should not be rate limited")
	}
}

func TestAPISecurityHeaders(t *testing.T) {
	routes := []struct {
		name, method, path string
		body               []byte
		cache              string
	}{
		{"entity", "GET", entityPath("account", gKey(1), "public"), nil, "no-store"},
		{"batch", "POST", "/v1/entities:batchGet", batchBody(t, Entity{Network: "public", Type: "account", Key: gKey(1)}), "no-store"},
		{"allowances", "GET", allowancesPath(gKey(1), ""), nil, "no-store"},
		{"latest", "GET", "/v1/snapshots/latest?network=public", nil, "public, max-age=60"},
		{"version", "GET", "/v1/snapshots/1?network=public", nil, "public, max-age=31536000, immutable"},
	}
	check := func(t *testing.T, rec *httptest.ResponseRecorder, status int, cache string) {
		t.Helper()
		if rec.Code != status {
			t.Fatalf("status=%d body=%s; want %d", rec.Code, rec.Body, status)
		}
		for k, v := range map[string]string{"X-Content-Type-Options": "nosniff", "Content-Type": "application/json; charset=utf-8", "Cache-Control": cache} {
			if got := rec.Header().Get(k); got != v {
				t.Errorf("%s=%q; want %q", k, got, v)
			}
		}
	}
	for _, route := range routes {
		for _, status := range []int{200, 400, 500, 429} {
			t.Run(fmt.Sprintf("%s/%d", route.name, status), func(t *testing.T) {
				f := writeSnapshots(t, entity.Public, 1)
				h := newServer(t, f.st, f.dir, nil)
				target, body := route.path, route.body
				cache := route.cache
				switch status {
				case 400:
					cache = "no-store"
					if route.method == "POST" {
						body = []byte(`{`)
					} else if strings.Contains(target, "?") {
						target += "&network=futurenet"
					} else {
						target += "?network=futurenet"
					}
				case 500:
					f.st.err = errors.New("store unavailable")
					cache = "no-store"
				case 429:
					cache = "no-store"
					for range DefaultBurstLimit {
						do(t, h, "GET", "/missing", "", nil)
					}
				}
				check(t, do(t, h, route.method, target, "application/json", body), status, cache)
			})
		}
	}
	t.Run("not found", func(t *testing.T) {
		check(t, do(t, newServer(t, &fakeStore{}, "", nil), "GET", "/missing", "", nil), 404, "no-store")
	})
	t.Run("panic", func(t *testing.T) {
		check(t, do(t, newServer(t, panicStore{&fakeStore{}}, "", nil), "GET", entityPath("account", gKey(1), "public"), "", nil), 500, "no-store")
	})
}

func TestSnapshotETagAndNotModified(t *testing.T) {
	f := writeSnapshots(t, entity.Public, 1, 2)
	h := newServer(t, f.st, f.dir, nil)
	path := "/v1/snapshots/latest?network=public"
	get := func(tags ...string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		for _, tag := range tags {
			req.Header.Add("If-None-Match", tag)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	first := get()
	tag := first.Header().Get("ETag")
	if first.Code != 200 || len(tag) < 3 || !strings.HasPrefix(tag, `"`) || !strings.HasSuffix(tag, `"`) {
		t.Fatalf("initial response: %d ETag=%q", first.Code, tag)
	}
	if !bytes.Equal(first.Body.Bytes(), f.raw[2]) {
		t.Fatal("snapshot bytes changed")
	}
	if got := get().Header().Get("ETag"); got != tag {
		t.Fatalf("unstable ETag %q != %q", got, tag)
	}
	for name, tags := range map[string][]string{"exact": {tag}, "weak": {"W/" + tag}, "list": {`"other", ` + tag}, "multiple lines": {`"other"`, tag}, "wildcard": {"*"}} {
		t.Run(name, func(t *testing.T) {
			rec := get(tags...)
			if rec.Code != 304 || rec.Body.Len() != 0 || rec.Header().Get("ETag") != tag || rec.Header().Get("Cache-Control") != "public, max-age=60" {
				t.Fatalf("conditional response: %d %v %s", rec.Code, rec.Header(), rec.Body)
			}
		})
	}
	for _, value := range []string{`"other"`, strings.Trim(tag, `"`)} {
		if rec := get(value); rec.Code != 200 || !bytes.Equal(rec.Body.Bytes(), f.raw[2]) {
			t.Fatalf("non-match %q: %d", value, rec.Code)
		}
	}
	f.st.snapshots["public|0"] = f.st.snapshots["public|1"]
	if rec := get(tag); rec.Code != 200 || rec.Header().Get("ETag") == tag || !bytes.Equal(rec.Body.Bytes(), f.raw[1]) {
		t.Fatalf("new version did not invalidate ETag: %d %v", rec.Code, rec.Header())
	}
	for name, remove := range map[string]func(){"missing row": func() { delete(f.st.snapshots, "public|0") }, "missing file": func() {
		f.st.snapshots["public|0"] = f.st.snapshots["public|1"]
		f.st.snapshots["public|0"] = store.SnapshotRecord{Network: entity.Public, Version: 99, ObjectKey: pipeline.VersionedName(entity.Public, 99)}
	}} {
		t.Run(name, func(t *testing.T) {
			remove()
			rec := get("*")
			if (rec.Code != 404 && rec.Code != 503) || rec.Header().Get("ETag") != "" || errorCode(t, rec) == "" {
				t.Fatalf("missing snapshot: %d %s", rec.Code, rec.Body)
			}
		})
	}
}

// Every route answers a method it does not serve with 405, an Allow header
// naming the one method it does serve, and the JSON error body; the store is
// never consulted (#214).
func TestAPIMethodNotAllowed(t *testing.T) {
	routes := []struct {
		path, allow string
	}{
		{entityPath("account", gKey(5), "public"), http.MethodGet},
		{"/v1/allowances/" + gKey(5) + "?network=public", http.MethodGet},
		{"/v1/snapshots/latest?network=public", http.MethodGet},
		{"/v1/entities:batchGet", http.MethodPost},
	}
	wrong := []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}
	for _, r := range routes {
		st := &fakeStore{}
		h := newServer(t, st, "", nil)
		for _, method := range wrong {
			if method == r.allow {
				continue
			}
			rec := do(t, h, method, r.path, "application/json", []byte(`{}`))
			if rec.Code != http.StatusMethodNotAllowed {
				t.Errorf("%s %s: status %d, want 405", method, r.path, rec.Code)
				continue
			}
			if got := rec.Header().Get("Allow"); got != r.allow {
				t.Errorf("%s %s: Allow = %q, want %q", method, r.path, got, r.allow)
			}
			if got := rec.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
				t.Errorf("%s %s: Content-Type = %q", method, r.path, got)
			}
			if code := errorCode(t, rec); code != codeMethodNotAllowed {
				t.Errorf("%s %s: error = %q, want %q", method, r.path, code, codeMethodNotAllowed)
			}
		}
		if len(st.asked) != 0 {
			t.Errorf("%s: store consulted on a rejected method: %v", r.path, st.asked)
		}
	}
}

// TestAPIErrorEnvelopeConsistency drives every error code the API returns
// through the real handler stack and checks that each response is the one
// documented envelope: {"error":{"code","message","request_id"}}, nothing
// else, with the catalog message for its code and the request ID from the
// X-Request-Id header. It fails if a code in errorCatalog is never produced
// here, or if the catalog and the OpenAPI ErrorCode enum disagree.
func TestAPIErrorEnvelopeConsistency(t *testing.T) {
	validBatch := func(n int) []byte {
		items := make([]string, n)
		for i := range items {
			items[i] = `{"network":"testnet","type":"account","key":"` + gKey(byte(i%200+1)) + `"}`
		}
		return []byte(`{"entities":[` + strings.Join(items, ",") + `]}`)
	}
	limited, err := New(Config{
		Store: &fakeStore{}, Renderer: mustRenderer(t), SnapshotDir: t.TempDir(),
		Now: func() time.Time { return testNow }, RateLimit: 0.001, BurstLimit: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	limitedHandler := limited.Handler()

	cases := []struct {
		name        string
		handler     http.Handler
		method      string
		target      string
		contentType string
		body        []byte
		status      int
		code        string
	}{
		{"unknown path", nil, "GET", "/v2/nothing", "", nil, 404, codeNotFound},
		{"unknown snapshot", nil, "GET", "/v1/snapshots/9?network=testnet", "", nil, 404, codeNotFound},
		{"wrong method", nil, "DELETE", "/v1/snapshots/latest?network=testnet", "", nil, 405, codeMethodNotAllowed},
		{"repeated network", nil, "GET", entityPath("account", gKey(1), "testnet") + "&network=public", "", nil, 400, codeInvalidQuery},
		{"bad version", nil, "GET", "/v1/snapshots/zero?network=testnet", "", nil, 400, codeInvalidVersion},
		{"unparsable body", nil, "POST", "/v1/entities:batchGet", "application/json", []byte("{"), 400, codeInvalidBody},
		{"empty batch", nil, "POST", "/v1/entities:batchGet", "application/json", []byte(`{"entities":[]}`), 400, codeInvalidBody},
		{"body too large", nil, "POST", "/v1/entities:batchGet", "application/json", bytes.Repeat([]byte(" "), MaxBodyBytes+1), 413, codeBodyTooLarge},
		{"not json", nil, "POST", "/v1/entities:batchGet", "text/plain", validBatch(1), 415, codeUnsupportedMedia},
		{"batch too big", nil, "POST", "/v1/entities:batchGet", "application/json", validBatch(MaxBatch + 1), 400, codeTooManyEntities},
		{"store failure", newServer(t, &fakeStore{err: errors.New("db down")}, "", nil), "GET", entityPath("account", gKey(1), "testnet"), "", nil, 500, codeInternal},
		{"handler panic", newServer(t, panicStore{&fakeStore{}}, "", nil), "GET", entityPath("account", gKey(1), "testnet"), "", nil, 500, codeInternal},
		{"store timeout", newServer(t, &fakeStore{err: context.DeadlineExceeded}, "", nil), "GET", entityPath("account", gKey(1), "testnet"), "", nil, 503, codeUnavailable},
		{"unknown network", nil, "GET", entityPath("account", gKey(1), "mars"), "", nil, 400, string(entity.ErrUnknownNetwork)},
		{"unknown snapshot network", nil, "GET", "/v1/snapshots/latest?network=mars", "", nil, 400, string(entity.ErrUnknownNetwork)},
		{"unknown type", nil, "GET", entityPath("planet", gKey(1), "testnet"), "", nil, 400, string(entity.ErrUnknownType)},
		{"invalid key", nil, "GET", entityPath("account", "GNOTAKEY", "testnet"), "", nil, 400, string(entity.ErrInvalidKey)},
		{"invalid allowance account", nil, "GET", "/v1/allowances/GNOTAKEY", "", nil, 400, string(entity.ErrInvalidKey)},
		// A muxed account is resolved to its G account, but a muxed asset issuer is refused.
		{"muxed asset issuer", nil, "GET", entityPath("asset", "USDC:"+mKey(t, gKey(1), 7), "testnet"), "", nil, 400, string(entity.ErrMuxedNotNormalized)},
		{"non-ascii domain", nil, "GET", entityPath("domain", "ex\u00e4mple.com", "testnet"), "", nil, 400, string(entity.ErrNonASCII)},
		{"rate limited", limitedHandler, "GET", entityPath("account", gKey(1), "testnet"), "", nil, 429, codeRateLimited},
	}

	// Spend the limited server's only token so its case is the second request.
	do(t, limitedHandler, "GET", entityPath("account", gKey(1), "testnet"), "", nil)

	defaultHandler := newServer(t, &fakeStore{}, "", nil)
	produced := map[string]bool{}
	seenIDs := map[string]bool{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := tc.handler
			if h == nil {
				h = defaultHandler
			}
			rec := do(t, h, tc.method, tc.target, tc.contentType, tc.body)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d; body %s", rec.Code, tc.status, rec.Body)
			}
			if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
				t.Errorf("Content-Type = %q", ct)
			}
			raw := rec.Body.Bytes()
			var shape map[string]map[string]json.RawMessage
			if err := json.Unmarshal(raw, &shape); err != nil {
				t.Fatalf("body is not the envelope: %v: %s", err, raw)
			}
			if len(shape) != 1 || len(shape["error"]) != 3 {
				t.Fatalf("envelope must be exactly error{code,message,request_id}: %s", raw)
			}
			var body errorBody
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&body); err != nil {
				t.Fatalf("decode envelope: %v: %s", err, raw)
			}
			e := body.Error
			if e.Code != tc.code {
				t.Errorf("code = %q, want %q", e.Code, tc.code)
			}
			if want := errorCatalog[tc.code]; want == "" || e.Message != want {
				t.Errorf("message = %q, want the catalog message %q", e.Message, want)
			}
			if id := rec.Header().Get(requestIDHeader); e.RequestID == "" || e.RequestID != id {
				t.Errorf("request_id = %q, X-Request-Id = %q", e.RequestID, id)
			}
			if len(e.RequestID) != 16 || strings.Trim(e.RequestID, "0123456789abcdef") != "" {
				t.Errorf("request_id %q is not 16 lowercase hex characters", e.RequestID)
			}
			if seenIDs[e.RequestID] {
				t.Errorf("request_id %q reused", e.RequestID)
			}
			seenIDs[e.RequestID] = true
			// Errors never echo request input.
			for _, echo := range []string{"mars", "planet", "GNOTAKEY", "zero", "nothing"} {
				if strings.Contains(string(raw), echo) {
					t.Errorf("error body echoes request input %q: %s", echo, raw)
				}
			}
			produced[e.Code] = true
		})
	}

	for code := range errorCatalog {
		if !produced[code] {
			t.Errorf("errorCatalog code %q is never produced by this test; add a case", code)
		}
	}
	if documented := openAPIErrorCodes(t); !equalSets(documented, errorCatalog) {
		t.Errorf("OpenAPI ErrorCode enum %v does not match errorCatalog", documented)
	}
}

func TestAPIErrorCatalogUsesNoBlockedTerms(t *testing.T) {
	reg, err := wording.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	for code, message := range errorCatalog {
		if blocked := reg.BlockedTerms(message); len(blocked) > 0 {
			t.Errorf("%s: message uses blocked terms %v", code, blocked)
		}
		if strings.Contains(strings.ToLower(message), "safe") {
			t.Errorf("%s: message says safe", code)
		}
		for _, internal := range []string{"benign", "unknown", "suspicious", "malicious"} {
			if strings.Contains(strings.ToLower(message), internal) {
				t.Errorf("%s: message names internal level %q", code, internal)
			}
		}
	}
}

func TestAPIErrorWithUncataloguedCodeFailsClosed(t *testing.T) {
	rec := httptest.NewRecorder()
	rec.Header().Set(requestIDHeader, "0123456789abcdef")
	writeError(rec, http.StatusBadRequest, "not_a_code")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d", rec.Code)
	}
	e := decode[errorBody](t, rec).Error
	if e.Code != codeInternal || e.Message != errorCatalog[codeInternal] || e.RequestID != "0123456789abcdef" {
		t.Errorf("uncatalogued code produced %+v", e)
	}
}

func TestAPIRequestIDOnSuccessAndInLog(t *testing.T) {
	var logged bytes.Buffer
	s, err := New(Config{
		Store: &fakeStore{}, Renderer: mustRenderer(t), SnapshotDir: t.TempDir(),
		Now: func() time.Time { return testNow }, Log: slog.New(slog.NewJSONHandler(&logged, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := do(t, s.Handler(), "GET", entityPath("account", gKey(1), "testnet"), "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	id := rec.Header().Get(requestIDHeader)
	if len(id) != 16 {
		t.Fatalf("X-Request-Id = %q", id)
	}
	if !strings.Contains(logged.String(), `"request_id":"`+id+`"`) {
		t.Errorf("log line does not carry the response's request ID %s: %s", id, logged.String())
	}
	// A client cannot choose its ID.
	req := httptest.NewRequest("GET", entityPath("account", gKey(1), "testnet"), nil)
	req.Header.Set(requestIDHeader, "attacker-chosen")
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Header().Get(requestIDHeader) == "attacker-chosen" {
		t.Error("client-sent X-Request-Id was echoed")
	}
}

func mustRenderer(t *testing.T) *wording.Renderer {
	t.Helper()
	reg, err := wording.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	rnd, err := wording.NewRenderer(reg, testRenderConfig)
	if err != nil {
		t.Fatal(err)
	}
	return rnd
}

// openAPIErrorCodes reads components.schemas.ErrorCode.enum from the OpenAPI document.
func openAPIErrorCodes(t *testing.T) []string {
	t.Helper()
	raw, err := schemas.FS.ReadFile("openapi/intel.v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components struct {
			Schemas struct {
				ErrorCode struct {
					Enum []string `yaml:"enum"`
				} `yaml:"ErrorCode"`
			} `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Components.Schemas.ErrorCode.Enum
}

func equalSets(list []string, catalog map[string]string) bool {
	if len(list) != len(catalog) {
		return false
	}
	for _, code := range list {
		if _, ok := catalog[code]; !ok {
			return false
		}
	}
	return true
}
