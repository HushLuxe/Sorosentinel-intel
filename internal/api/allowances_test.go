package api

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/store"
	"github.com/SoroSentinel/Sorosentinel-intel/schemas"
)

func allowancesPath(account, query string) string {
	if query != "" {
		query = "?" + query
	}
	return "/v1/allowances/" + account + query
}

func TestAllowancesNeverPopulated(t *testing.T) {
	st := &fakeStore{}
	rec := do(t, newServer(t, st, "", nil), "GET", allowancesPath(gKey(9), ""), "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	// Null coverage, an empty list, and no reassuring prose anywhere.
	raw := rec.Body.String()
	for _, want := range []string{
		`"latest_ledger":null`, `"covered_from_ledger":null`, `"covered_to_ledger":null`, `"allowances":[]`,
	} {
		if !strings.Contains(raw, want) {
			t.Errorf("body missing %s: %s", want, raw)
		}
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["schema"] != "sorosentinel.allowances/1" || got["network"] != "public" || got["account"] != gKey(9) {
		t.Errorf("body = %v", got)
	}
	if len(st.asked) != 1 || st.asked[0] != (store.LookupKey{Network: entity.Public, Type: entity.Account, Key: gKey(9)}) {
		t.Errorf("asked = %+v; network must default to public", st.asked)
	}
}

func TestAllowancesExpiredLiveAndOrdering(t *testing.T) {
	owner := gKey(9)
	st := &fakeStore{allowance: map[string]store.AllowancePage{"public|" + owner: {
		LatestLedger: 130, HasLatest: true,
		CoveredFrom: 100, CoveredTo: 120, HasCoverage: true,
		Entries: []store.AllowanceEntry{
			// Deliberately unsorted and including a zero (revoked) row.
			{Token: cKey(5), Spender: gKey(2), Amount: "0", ExpirationLedger: 0, LastEventLedger: 110},
			{Token: cKey(5), Spender: gKey(3), Amount: "18446744073709551616", ExpirationLedger: 119, LastEventLedger: 111},
			{Token: cKey(5), Spender: gKey(1), Amount: "1", ExpirationLedger: 121, LastEventLedger: 112},
			{Token: cKey(4), Spender: gKey(8), Amount: "42", ExpirationLedger: 0, LastEventLedger: 113},
		},
	}}}
	rec := do(t, newServer(t, st, "", nil), "GET", allowancesPath(owner, ""), "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	raw := rec.Body.String()
	got := decode[AllowancesResponse](t, rec)
	if got.LatestLedger == nil || *got.LatestLedger != 130 ||
		got.CoveredFrom == nil || *got.CoveredFrom != 100 || got.CoveredTo == nil || *got.CoveredTo != 120 {
		t.Errorf("ledger fields = %+v", got)
	}
	if len(got.Allowances) != 3 {
		t.Fatalf("allowances = %+v; the zero row must be excluded", got.Allowances)
	}
	if !slices.IsSortedFunc(got.Allowances, func(a, b Allowance) int {
		if c := strings.Compare(a.Token, b.Token); c != 0 {
			return c
		}
		return strings.Compare(a.Spender, b.Spender)
	}) {
		t.Errorf("order = %+v; want (token, spender)", got.Allowances)
	}
	bySpender := map[string]Allowance{}
	for _, a := range got.Allowances {
		bySpender[a.Spender] = a
	}
	if bySpender[gKey(8)].Expired {
		t.Error("expiration_ledger 0 means no expiration and is never expired")
	}
	if !bySpender[gKey(3)].Expired {
		t.Error("expiration 119 before covered_to 120 must be expired")
	}
	if bySpender[gKey(1)].Expired {
		t.Error("expiration 121 after covered_to 120 must not be expired")
	}
	if bySpender[gKey(3)].Amount != "18446744073709551616" {
		t.Errorf("amount = %q; must keep full precision as a string", bySpender[gKey(3)].Amount)
	}
	if !strings.Contains(raw, `"amount":"18446744073709551616"`) {
		t.Error("amount must serialize as a JSON string")
	}
	if l := bySpender[gKey(3)]; l.LastEventLedger != 111 || l.ExpirationLedger != 119 {
		t.Errorf("ledger fields = %+v", l)
	}
}

func TestAllowancesMuxedOwnerNormalized(t *testing.T) {
	owner := gKey(9)
	st := &fakeStore{}
	rec := do(t, newServer(t, st, "", nil), "GET", allowancesPath(mKey(t, owner, 42), "network=testnet"), "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if got := decode[AllowancesResponse](t, rec); got.Account != owner {
		t.Errorf("account = %q; want the G... account", got.Account)
	}
	if len(st.asked) != 1 || st.asked[0].Key != owner || st.asked[0].Network != entity.Testnet {
		t.Errorf("asked = %+v", st.asked)
	}
}

func TestAllowancesMuxedAndInvalidAccount(t *testing.T) {
	owner := gKey(9)
	page := store.AllowancePage{
		LatestLedger: 130, HasLatest: true,
		CoveredFrom: 100, CoveredTo: 120, HasCoverage: true,
		Entries: []store.AllowanceEntry{
			{Token: cKey(5), Spender: gKey(2), Amount: "42", ExpirationLedger: 0, LastEventLedger: 110},
		},
	}
	st := &fakeStore{allowance: map[string]store.AllowancePage{"public|" + owner: page}}

	// A valid M... input returns the same allowances as its underlying G...
	recM := do(t, newServer(t, st, "", nil), "GET", allowancesPath(mKey(t, owner, 42), "network=public"), "", nil)
	recG := do(t, newServer(t, st, "", nil), "GET", allowancesPath(owner, "network=public"), "", nil)
	if recM.Code != http.StatusOK || recG.Code != http.StatusOK {
		t.Fatalf("status %d / %d: %s %s", recM.Code, recG.Code, recM.Body, recG.Body)
	}
	rawM := recM.Body.String() // capture before decode drains the buffer
	muxed := decode[AllowancesResponse](t, recM)
	direct := decode[AllowancesResponse](t, recG)
	if muxed.Account != owner {
		t.Errorf("account = %q, want the G... account %q", muxed.Account, owner)
	}
	if !reflect.DeepEqual(muxed.Allowances, direct.Allowances) {
		t.Errorf("muxed allowances %+v differ from G... allowances %+v", muxed.Allowances, direct.Allowances)
	}

	// A malformed account is rejected with the structured 400 envelope.
	rec := do(t, newServer(t, &fakeStore{}, "", nil), "GET", allowancesPath("GNOTAKEY", ""), "", nil)
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != string(entity.ErrInvalidKey) {
		t.Fatalf("invalid: status %d body %s", rec.Code, rec.Body)
	}

	// The successful response conforms to schemas/jsonschema/Allowances.json.
	loadSchemas(t).check(t, "allowances (muxed)", "Allowances", []byte(rawM))
}

func TestAllowancesBadInput(t *testing.T) {
	cases := []struct {
		name   string
		target string
		code   string
	}{
		{"unknown network", allowancesPath(gKey(9), "network=futurenet"), string(entity.ErrUnknownNetwork)},
		{"malformed account", allowancesPath("not-an-account", ""), string(entity.ErrInvalidKey)},
		{"checksum-breaking account", allowancesPath(gKey(9)[:55]+"A", ""), string(entity.ErrInvalidKey)},
		{"repeated network", allowancesPath(gKey(9), "network=public&network=testnet"), codeInvalidQuery},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := do(t, newServer(t, &fakeStore{}, "", nil), "GET", c.target, "", nil)
			if rec.Code != http.StatusBadRequest || errorCode(t, rec) != c.code {
				t.Fatalf("status %d body %s; want 400 %s", rec.Code, rec.Body, c.code)
			}
		})
	}
}

func TestAllowancesRowsWithoutCoverageFailLoud(t *testing.T) {
	owner := gKey(9)
	st := &fakeStore{allowance: map[string]store.AllowancePage{"public|" + owner: {
		Entries: []store.AllowanceEntry{{Token: cKey(1), Spender: gKey(2), Amount: "5", LastEventLedger: 100}},
	}}}
	rec := do(t, newServer(t, st, "", nil), "GET", allowancesPath(owner, ""), "", nil)
	if rec.Code != http.StatusInternalServerError || errorCode(t, rec) != codeInternal {
		t.Fatalf("status %d body %s; rows without coverage are an internal error", rec.Code, rec.Body)
	}
}

func TestAllowancesStoreFailureIsNotClean(t *testing.T) {
	st := &fakeStore{err: context.DeadlineExceeded}
	rec := do(t, newServer(t, st, "", nil), "GET", allowancesPath(gKey(9), ""), "", nil)
	if rec.Code != http.StatusServiceUnavailable || errorCode(t, rec) != codeUnavailable {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
}

func TestAllowancesAmountsAreExactStrings(t *testing.T) {
	owner := gKey(9)
	amounts := []string{"1", "42", "18446744073709551616", "999999999999999999999999999999999999999"}
	var entries []store.AllowanceEntry
	for i, amount := range amounts {
		entries = append(entries, store.AllowanceEntry{
			Token: cKey(byte(i + 1)), Spender: gKey(byte(i + 1)), Amount: amount, LastEventLedger: 100,
		})
	}
	st := &fakeStore{allowance: map[string]store.AllowancePage{"public|" + owner: {
		LatestLedger: 110, HasLatest: true, CoveredFrom: 100, CoveredTo: 105, HasCoverage: true, Entries: entries,
	}}}
	rec := do(t, newServer(t, st, "", nil), "GET", allowancesPath(owner, ""), "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	loadSchemas(t).check(t, "allowances", "Allowances", rec.Body.Bytes())

	var body struct {
		Allowances []map[string]json.RawMessage `json:"allowances"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Allowances) != len(amounts) {
		t.Fatalf("allowances = %d, want %d", len(body.Allowances), len(amounts))
	}
	amountRE := regexp.MustCompile(`^[0-9]+$`)
	for i, a := range body.Allowances {
		raw := a["amount"]
		if len(raw) == 0 || raw[0] != '"' {
			t.Errorf("amount %d = %s, want a JSON string", i, raw)
			continue
		}
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			t.Errorf("amount %d = %s: %v", i, raw, err)
			continue
		}
		if !amountRE.MatchString(s) {
			t.Errorf("amount %d = %q, want ^[0-9]+$", i, s)
		}
	}

	rawSchema, err := schemas.FS.ReadFile("jsonschema/Allowances.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(rawSchema, &schema); err != nil {
		t.Fatal(err)
	}
	amountSchema := schema["properties"].(map[string]any)["allowances"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)["amount"].(map[string]any)
	if amountSchema["type"] != "string" {
		t.Errorf("schema amount type = %v, want string", amountSchema["type"])
	}
	not, ok := amountSchema["not"].(map[string]any)
	if !ok || not["type"] != "number" {
		t.Errorf("schema amount must explicitly forbid numeric types: %v", amountSchema)
	}
	var doc any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	doc.(map[string]any)["allowances"].([]any)[0].(map[string]any)["amount"] = 42.0
	if errs := loadSchemas(t).validate("Allowances", doc); len(errs) == 0 {
		t.Error("schema accepted a numeric amount")
	}
}

func TestAllowancesMethodNotAllowed(t *testing.T) {
	rec := do(t, newServer(t, &fakeStore{}, "", nil), "POST", allowancesPath(gKey(9), ""), "", nil)
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("status %d allow %q", rec.Code, rec.Header().Get("Allow"))
	}
}
