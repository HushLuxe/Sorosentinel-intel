package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/stellar/go-stellar-sdk/xdr"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest/xdrcompat"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest/xdrcompat/xdrtest"
)

// entryXDR marshals the LedgerEntryData of a synthetic account whose
// home_domain is domain (the field a SetOptions op writes).
func entryXDR(t *testing.T, n byte, domain string) string {
	t.Helper()
	s, err := xdr.MarshalBase64(xdrtest.Account(n, domain).Data)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestHomeDomain(t *testing.T) {
	acct := xdrtest.Address(7)
	key, err := xdrcompat.AccountKey(acct)
	if err != nil {
		t.Fatal(err)
	}
	data := func(n byte, domain string) string {
		s, err := xdr.MarshalBase64(xdrtest.Account(n, domain).Data)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	cases := map[string]struct {
		result     string
		wantDomain string
		wantFound  bool
		wantErr    bool
	}{
		"found":         {`{"entries":[{"key":"` + key + `","xdr":"` + data(7, "example.org") + `","lastModifiedLedgerSeq":5,"extXdr":"AAAAAA=="}],"latestLedger":9}`, "example.org", true, false},
		"unset":         {`{"entries":[{"key":"` + key + `","xdr":"` + data(7, "") + `","lastModifiedLedgerSeq":5}],"latestLedger":9}`, "", true, false},
		"missing":       {`{"entries":[],"latestLedger":9}`, "", false, false},
		"missing null":  {`{"entries":null,"latestLedger":9}`, "", false, false},
		"no latest":     {`{"entries":[]}`, "", false, true},
		"two entries":   {`{"entries":[{"key":"` + key + `","xdr":"` + data(7, "") + `"},{"key":"` + key + `","xdr":"` + data(7, "") + `"}],"latestLedger":9}`, "", false, true},
		"other key":     {`{"entries":[{"key":"AAAA","xdr":"` + data(7, "") + `"}],"latestLedger":9}`, "", false, true},
		"other account": {`{"entries":[{"key":"` + key + `","xdr":"` + data(8, "example.org") + `"}],"latestLedger":9}`, "", false, true},
		"no xdr":        {`{"entries":[{"key":"` + key + `"}],"latestLedger":9}`, "", false, true},
		"garbage xdr":   {`{"entries":[{"key":"` + key + `","xdr":"AAAA"}],"latestLedger":9}`, "", false, true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			cl := serve(t, Config{}, func(w http.ResponseWriter, req request, raw map[string]any) {
				p, _ := json.Marshal(raw["params"])
				if req.Method != "getLedgerEntries" || string(p) != `{"keys":["`+key+`"],"xdrFormat":"base64"}` {
					t.Errorf("request = %s %s", req.Method, p)
				}
				reply(w, req.ID, c.result)
			})
			d, found, err := cl.HomeDomain(context.Background(), acct)
			if (err != nil) != c.wantErr || d != c.wantDomain || found != c.wantFound {
				t.Errorf("got (%q, %v, %v)", d, found, err)
			}
		})
	}
}

// An account's home_domain changes over time through SetOptions operations:
// set, updated to a new value, then cleared with an empty string. Each read
// must report the ledger entry's current value exactly, including "" for a
// cleared field on an account that still exists.
func TestHomeDomainSetUpdateClear(t *testing.T) {
	acct := xdrtest.Address(7)
	key, err := xdrcompat.AccountKey(acct)
	if err != nil {
		t.Fatal(err)
	}
	steps := []struct {
		domain     string // value currently in the account entry
		wantDomain string
		wantFound  bool
	}{
		{"issuer.example", "issuer.example", true},         // initial SetOptions set
		{"new-issuer.example", "new-issuer.example", true}, // updated to a new domain
		{"", "", true}, // cleared with ""
	}
	var call atomic.Int32
	cl := serve(t, Config{}, func(w http.ResponseWriter, req request, raw map[string]any) {
		p, _ := json.Marshal(raw["params"])
		if req.Method != "getLedgerEntries" || string(p) != `{"keys":["`+key+`"],"xdrFormat":"base64"}` {
			t.Errorf("request = %s %s", req.Method, p)
		}
		i := int(call.Add(1)) - 1
		if i >= len(steps) {
			t.Error("extra getLedgerEntries call")
			i = len(steps) - 1
		}
		reply(w, req.ID, `{"entries":[{"key":"`+key+`","xdr":"`+entryXDR(t, 7, steps[i].domain)+`","lastModifiedLedgerSeq":5}],"latestLedger":9}`)
	})
	for i, s := range steps {
		d, found, err := cl.HomeDomain(context.Background(), acct)
		if err != nil || d != s.wantDomain || found != s.wantFound {
			t.Errorf("step %d (%q): got (%q, %v, %v)", i, s.domain, d, found, err)
		}
	}
}

// The RPC layer returns the raw on-chain home_domain verbatim: sanitizing it
// here would hide hostile input from detectors. The repository convention is
// that consumers normalize with entity.NormalizeKey(entity.Domain, ...),
// which rejects control characters (invalid_key) and non-ASCII bytes
// (non_ascii) before any use (pipeline.go, homedomain.go).
func TestHomeDomainUntrustedControlCharacters(t *testing.T) {
	acct := xdrtest.Address(7)
	key, err := xdrcompat.AccountKey(acct)
	if err != nil {
		t.Fatal(err)
	}
	raws := []string{
		"exa\x07mple.com",   // ASCII BEL
		"example.com\x00",   // NUL
		"exa\nmple.com",     // newline
		"ex ample.com",      // space
		"example.com\u202e", // U+202E bidi override
		"exámple.com",       // non-ASCII
	}
	for _, raw := range raws {
		cl := serve(t, Config{}, func(w http.ResponseWriter, req request, _ map[string]any) {
			reply(w, req.ID, `{"entries":[{"key":"`+key+`","xdr":"`+entryXDR(t, 7, raw)+`"}],"latestLedger":9}`)
		})
		d, found, err := cl.HomeDomain(context.Background(), acct)
		if err != nil || !found || d != raw {
			t.Errorf("%q: extraction got (%q, %v, %v), want the raw value", raw, d, found, err)
			continue
		}
		var ee *entity.Error
		if _, nerr := entity.NormalizeKey(entity.Domain, d); !errors.As(nerr, &ee) ||
			(ee.Code != entity.ErrInvalidKey && ee.Code != entity.ErrNonASCII) {
			t.Errorf("%q: NormalizeKey err = %v, want invalid_key or non_ascii", raw, nerr)
		}
	}
}

func TestHomeDomainRejectsBadAccount(t *testing.T) {
	cl := serve(t, Config{}, func(w http.ResponseWriter, req request, _ map[string]any) {
		t.Error("request sent for an invalid account")
	})
	if _, _, err := cl.HomeDomain(context.Background(), "M"+xdrtest.Address(7)[1:]); !errors.Is(err, xdrcompat.ErrInvalidData) {
		t.Errorf("err = %v", err)
	}
}
