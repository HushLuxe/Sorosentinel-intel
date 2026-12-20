package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/signal"
)

// TestUnknownEntityReturnsNoSignals pins the unknown-entity contract
// (issue #201): a lookup with no stored verdict is a 200 no_signals
// result carrying its as_of attribution, never an error and never
// reassurance. Absence of data is reported as absence, with the
// response limited to the public allowlist fields.
func TestUnknownEntityReturnsNoSignals(t *testing.T) {
	st := &fakeStore{}
	rec := do(t, newServer(t, st, "", nil), "GET", entityPath("account", gKey(9), "public"), "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	raw := rec.Body.String()
	got := decode[EntitySignal](t, rec)
	if got.SignalLevel != signal.NoSignals {
		t.Errorf("signal_level = %s, want %s", got.SignalLevel, signal.NoSignals)
	}
	if got.AsOf != "2026-10-28T12:00:00Z" {
		t.Errorf("as_of = %q, want the lookup time", got.AsOf)
	}
	if got.Entity != (Entity{Network: "public", Type: "account", Key: gKey(9)}) {
		t.Errorf("entity = %+v", got.Entity)
	}
	// No verdict means no facts, statements, or verdict fields: there is
	// nothing to attribute a statement to.
	if len(got.Facts) != 0 || len(got.Statements) != 0 || got.Disputed != nil || got.RulesetVersion != "" {
		t.Errorf("unknown entity must carry no facts or verdict fields: %+v", got)
	}
	// The wire form carries exactly the public allowlist keys, so no
	// internal label can leak alongside the no_signals outcome.
	var wire map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &wire); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"entity", "signal_level", "as_of", "facts", "statements"} {
		if _, ok := wire[key]; !ok {
			t.Errorf("response is missing %q: %s", key, raw)
		}
	}
	if len(wire) != 5 {
		t.Errorf("response keys = %v, want only the public allowlist: %s", wire, raw)
	}
}
