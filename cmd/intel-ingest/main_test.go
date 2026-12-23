package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest/xdrcompat"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest/xdrcompat/xdrtest"
)

// Intel #54 AC 3: an ingest log line carries ledger coordinates and counts, never
// the strings it read out of the ledger. A home domain is attacker-owned text;
// echoing it into logs puts it in front of whatever reads them, and an issuer or
// contract id in a log is a person's account in a search box.
//
// The check is an allowlist of field names rather than a list of banned strings,
// so adding a field to the sink is a deliberate act instead of a silent widening.
func TestLogSinkLogsCountsOnly(t *testing.T) {
	const (
		issuer  = "GD3MH5CY4ZXLHD4XJHZ5HFTP7HNYJBNGWBZJGQPZJJVX"
		account = "GBZYAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA7VUB"
		domain  = "give-us-your-secret-keys.example"
		seed    = "AAAAAgAAAAB" + issuer
	)
	f := ingest.LedgerFacts{
		Network: entity.Testnet, Sequence: 42, CloseTime: 1_700_000_000,
		Facts: xdrcompat.Facts{
			Assets:      []xdrcompat.Asset{{Code: "USD1", Issuer: issuer}, {Code: "EVIL", Issuer: issuer}},
			HomeDomains: []xdrcompat.HomeDomain{{Account: account, Domain: domain}},
		},
	}
	var logs bytes.Buffer
	if err := (logSink{slog.New(slog.NewJSONHandler(&logs, nil))}).Ledger(context.Background(), f); err != nil {
		t.Fatalf("sink: %v", err)
	}
	line := strings.TrimSpace(logs.String())
	if n := strings.Count(line, "\n"); n != 0 {
		t.Fatalf("one ledger, %d log lines", n+1)
	}
	got := map[string]any{}
	if err := json.Unmarshal([]byte(line), &got); err != nil {
		t.Fatalf("line is not JSON: %v", err)
	}
	for k := range got {
		if !allowedSinkFields[k] {
			t.Errorf("the sink logged a new field %q; widen the allowlist only with a reason", k)
		}
	}
	for _, hostile := range []string{issuer, account, domain, seed, "USD1", "EVIL"} {
		if strings.Contains(line, hostile) {
			t.Errorf("the sink logged untrusted ledger content %q", hostile)
		}
	}
	// And the counts it is supposed to carry are really there, or the allowlist
	// above would also pass an empty line.
	if got["seq"] != float64(42) || got["assets"] != float64(2) || got["home_domains"] != float64(1) {
		t.Errorf("counts missing from the ledger line: %s", line)
	}
}

var allowedSinkFields = map[string]bool{
	"time": true, "level": true, "msg": true, "network": true,
	"seq": true, "assets": true, "home_domains": true,
}

// TestHaltKindAlwaysNamesACause is the other half of the same promise: the alert
// line must match a rule, so an exit that cannot be classified still gets a kind
// rather than a blank field an operator would have to guess at.
func TestHaltKindAlwaysNamesACause(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{ingest.ErrGap, ingest.HaltGap},
		{fmt.Errorf("ledger 100: %w", ingest.ErrGap), ingest.HaltGap},
		{errors.New("something nobody has classified"), "unclassified"},
	}
	for _, c := range cases {
		if got := haltKind(c.err); got != c.want {
			t.Errorf("haltKind(%v) = %q, want %q", c.err, got, c.want)
		}
		if got := haltKind(c.err); got == "" {
			t.Errorf("haltKind returned empty for %v: no rule could match it", c.err)
		}
	}
	if got := haltKind(nil); got != "unclassified" {
		t.Errorf("haltKind(nil) = %q; a nil exit still needs a label", got)
	}
}

func TestRequiredFlags(t *testing.T) {
	for _, args := range [][]string{{"-network", "testnet"}, {"-rpc-url", "https://rpc.example"}} {
		var stderr bytes.Buffer
		if code := run(t.Context(), args, &stderr, nil, nil, nil); code != 2 || !strings.Contains(stderr.String(), "Usage of intel-ingest") {
			t.Fatalf("%v: exit %d: %s", args, code, stderr.String())
		}
	}
}

type pageSource struct{}

func (pageSource) NetworkPassphrase(context.Context) (string, error) {
	return ingest.TestnetPassphrase, nil
}
func (pageSource) Range(context.Context) (ingest.Range, error) {
	return ingest.Range{Oldest: 1, Latest: 2}, nil
}
func (pageSource) Ledgers(context.Context, uint32, uint32) ([]ingest.RawLedger, error) {
	var page []ingest.RawLedger
	for seq := uint32(1); seq <= 2; seq++ {
		l := xdrtest.Ledger{Seq: seq, Prev: xdrtest.Hash(seq - 1)}
		page = append(page, ingest.RawLedger{Sequence: seq, Hash: fmt.Sprintf("%x", xdrtest.Hash(seq)), Meta: l.Bytes()})
	}
	return page, nil
}

type cancelSink struct{ cancel context.CancelFunc }

func (s cancelSink) Ledger(context.Context, ingest.LedgerFacts) error { s.cancel(); return nil }

func TestShutdownFinishesCurrentLedger(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cp := ingest.NewMemoryCheckpoint()
	var stderr bytes.Buffer
	code := run(ctx, []string{"-network", "testnet", "-rpc-url", "https://rpc.example", "-start-ledger", "1"}, &stderr, cp, cancelSink{cancel}, func(string) (ingest.Source, error) { return pageSource{}, nil })
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if seq, ok, err := cp.Last(t.Context(), entity.Testnet); err != nil || !ok || seq != 1 {
		t.Fatalf("checkpoint = %d, %t, %v", seq, ok, err)
	}
}

func TestPublicWorkerRejectsTestnet(t *testing.T) {
	cp := ingest.NewMemoryCheckpoint()
	var stderr bytes.Buffer
	code := run(t.Context(), []string{"-network", "public", "-rpc-url", "https://rpc.example", "-start-ledger", "1"}, &stderr, cp, nil, func(string) (ingest.Source, error) { return pageSource{}, nil })
	if code != 1 || !strings.Contains(stderr.String(), ingest.HaltWrongNetwork) {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if _, ok, err := cp.Last(t.Context(), entity.Public); ok || err != nil {
		t.Fatalf("public checkpoint present=%t err=%v", ok, err)
	}
}

// futureSource serves ledger 1 as a valid ledger and ledger 2 as a meta whose
// version this build does not know, the way a protocol upgrade would first show
// up.
type futureSource struct{}

func (futureSource) NetworkPassphrase(context.Context) (string, error) {
	return ingest.TestnetPassphrase, nil
}
func (futureSource) Range(context.Context) (ingest.Range, error) {
	return ingest.Range{Oldest: 1, Latest: 2}, nil
}
func (futureSource) Ledgers(_ context.Context, start, _ uint32) ([]ingest.RawLedger, error) {
	good := xdrtest.Ledger{Seq: 1, Prev: xdrtest.Hash(0)}.Bytes()
	future := xdrtest.Ledger{Seq: 2, Prev: xdrtest.Hash(1)}.Bytes()
	future[3] = 3 // LedgerCloseMeta v3
	all := []ingest.RawLedger{
		{Sequence: 1, Hash: fmt.Sprintf("%x", xdrtest.Hash(1)), Meta: good},
		{Sequence: 2, Hash: fmt.Sprintf("%x", xdrtest.Hash(2)), Meta: future},
	}
	return all[start-1:], nil
}

// An unknown XDR version stops the ingest loop: exit code 1 and the alert line
// with the unknown_xdr kind, with the checkpoint left on the last ledger that
// was fully processed. Starting again meets the same ledger and halts again.
func TestUnknownXDRVersionExitsNonZeroWithoutAdvancing(t *testing.T) {
	cp := ingest.NewMemoryCheckpoint()
	args := []string{"-network", "testnet", "-rpc-url", "https://rpc.example", "-start-ledger", "1", "-poll", "1ms"}
	source := func(string) (ingest.Source, error) { return futureSource{}, nil }
	for attempt := 1; attempt <= 2; attempt++ {
		var stderr bytes.Buffer
		if code := run(t.Context(), args, &stderr, cp, logSink{slog.New(slog.NewJSONHandler(&stderr, nil))}, source); code != 1 {
			t.Fatalf("attempt %d: exit %d, want 1: %s", attempt, code, stderr.String())
		}
		var halt map[string]any
		for _, line := range strings.Split(strings.TrimSpace(stderr.String()), "\n") {
			var m map[string]any
			if json.Unmarshal([]byte(line), &m) == nil && m["msg"] == "ingest halted" {
				halt = m
			}
		}
		if halt == nil || halt["halt"] != true || halt["halt_kind"] != ingest.HaltUnknownXDR || halt["alert"] == nil {
			t.Fatalf("attempt %d: halt line = %v in %s", attempt, halt, stderr.String())
		}
		if seq, ok, err := cp.Last(t.Context(), entity.Testnet); err != nil || !ok || seq != 1 {
			t.Fatalf("attempt %d: checkpoint = %d, %t, %v; want 1", attempt, seq, ok, err)
		}
	}
}

// chunkSource serves ledgers 1..latest and records every (start, limit) it is
// asked for. With overshoot it ignores limit and returns that many extra
// ledgers, the way a misbehaving endpoint would.
type chunkSource struct {
	latest    uint32
	overshoot uint32
	calls     [][2]uint32
}

func (s *chunkSource) NetworkPassphrase(context.Context) (string, error) {
	return ingest.TestnetPassphrase, nil
}
func (s *chunkSource) Range(context.Context) (ingest.Range, error) {
	return ingest.Range{Oldest: 1, Latest: s.latest}, nil
}
func (s *chunkSource) Ledgers(_ context.Context, start, limit uint32) ([]ingest.RawLedger, error) {
	s.calls = append(s.calls, [2]uint32{start, limit})
	var page []ingest.RawLedger
	for seq := start; seq < start+limit+s.overshoot && seq <= s.latest; seq++ {
		l := xdrtest.Ledger{Seq: seq, Prev: xdrtest.Hash(seq - 1)}
		page = append(page, ingest.RawLedger{Sequence: seq, Hash: fmt.Sprintf("%x", xdrtest.Hash(seq)), Meta: l.Bytes()})
	}
	return page, nil
}

// stopAt cancels the run once the ledger stop has been handed to the sink, and
// records the sequences it saw.
type stopAt struct {
	stop   uint32
	cancel context.CancelFunc
	seqs   []uint32
}

func (s *stopAt) Ledger(_ context.Context, f ingest.LedgerFacts) error {
	s.seqs = append(s.seqs, f.Sequence)
	if f.Sequence == s.stop {
		s.cancel()
	}
	return nil
}

// TestIngestBatchSizeValidationAndChunking pins -batch-size (#199): it is bounded
// to 1-200 with a default, anything else exits 2 before any source is built, it
// is the same setting as the older -page-size, and a ledger range is fetched in
// chunks of exactly that size, in order, with nothing skipped or repeated.
func TestIngestBatchSizeValidationAndChunking(t *testing.T) {
	base := []string{"-network", "testnet", "-rpc-url", "https://rpc.example", "-poll", "1ms"}
	with := func(extra ...string) []string { return append(append([]string{}, base...), extra...) }

	t.Run("invalid values exit 2 and never reach the source", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			args []string
			want string // text the operator must see, besides the exit status
		}{
			{"zero", with("-start-ledger", "1", "-batch-size", "0"), "-batch-size 0"},
			{"one over the limit", with("-start-ledger", "1", "-batch-size", "201"), "-batch-size 201"},
			{"far over the limit", with("-start-ledger", "1", "-batch-size", "4294967295"), "-batch-size 4294967295"},
			{"negative", with("-start-ledger", "1", "-batch-size", "-1"), "-batch-size"},
			{"not a number", with("-start-ledger", "1", "-batch-size", "ten"), "-batch-size"},
			{"empty", with("-start-ledger", "1", "-batch-size", ""), "-batch-size"},
			{"old name, zero", with("-start-ledger", "1", "-page-size", "0"), "-page-size 0"},
			{"old name, over the limit", with("-start-ledger", "1", "-page-size", "201"), "-page-size 201"},
			{"the two names disagree", with("-start-ledger", "1", "-batch-size", "4", "-page-size", "5"), "same setting"},
			{"a stray argument", with("-start-ledger", "1", "-batch-size", "4", "extra"), "Usage of intel-ingest"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var stderr bytes.Buffer
				built := false
				code := run(t.Context(), tc.args, &stderr, ingest.NewMemoryCheckpoint(), nil, func(string) (ingest.Source, error) {
					built = true
					return &chunkSource{latest: 1}, nil
				})
				if code != 2 || built || !strings.Contains(stderr.String(), tc.want) {
					t.Fatalf("exit %d, source built=%t, stderr %q; want exit 2, no source, and %q", code, built, stderr.String(), tc.want)
				}
			})
		}
	})

	t.Run("a range is fetched in chunks of exactly that size", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			args   []string
			start  uint32
			latest uint32
			want   [][2]uint32
		}{
			{"batch 4 over 1-10: a short last chunk", with("-batch-size", "4"), 1, 10, [][2]uint32{{1, 4}, {5, 4}, {9, 4}}},
			{"batch 1: one ledger per call", with("-batch-size", "1"), 1, 5, [][2]uint32{{1, 1}, {2, 1}, {3, 1}, {4, 1}, {5, 1}}},
			{"batch 5 divides the range exactly", with("-batch-size", "5"), 1, 10, [][2]uint32{{1, 5}, {6, 5}}},
			{"batch 200 covers a small range in one call", with("-batch-size", "200"), 1, 10, [][2]uint32{{1, 200}}},
			{"the default is 10", base, 1, 25, [][2]uint32{{1, 10}, {11, 10}, {21, 10}}},
			{"the old name still sets it", with("-page-size", "3"), 1, 7, [][2]uint32{{1, 3}, {4, 3}, {7, 3}}},
			{"both names, same value", with("-batch-size", "3", "-page-size", "3"), 1, 7, [][2]uint32{{1, 3}, {4, 3}, {7, 3}}},
			{"a range that starts mid-way", with("-batch-size", "3"), 6, 10, [][2]uint32{{6, 3}, {9, 3}}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				src := &chunkSource{latest: tc.latest}
				sink := &stopAt{stop: tc.latest, cancel: cancel}
				cp := ingest.NewMemoryCheckpoint()
				var stderr bytes.Buffer
				args := append(append([]string{}, tc.args...), "-start-ledger", fmt.Sprint(tc.start))
				if code := run(ctx, args, &stderr, cp, sink, func(string) (ingest.Source, error) { return src, nil }); code != 0 {
					t.Fatalf("exit %d: %s", code, stderr.String())
				}
				if fmt.Sprint(src.calls) != fmt.Sprint(tc.want) {
					t.Errorf("getLedgers calls (start, limit) = %v, want %v", src.calls, tc.want)
				}
				var wantSeqs []uint32
				for s := tc.start; s <= tc.latest; s++ {
					wantSeqs = append(wantSeqs, s)
				}
				if fmt.Sprint(sink.seqs) != fmt.Sprint(wantSeqs) {
					t.Errorf("ledgers handled = %v, want %v: none skipped, none repeated", sink.seqs, wantSeqs)
				}
				if seq, ok, err := cp.Last(t.Context(), entity.Testnet); err != nil || !ok || seq != tc.latest {
					t.Errorf("checkpoint = %d, %t, %v; want %d", seq, ok, err, tc.latest)
				}
			})
		}
	})

	t.Run("a source that ignores the limit halts instead of being trusted", func(t *testing.T) {
		src := &chunkSource{latest: 10, overshoot: 2}
		cp := ingest.NewMemoryCheckpoint()
		sink := &stopAt{stop: 99, cancel: func() {}}
		var stderr bytes.Buffer
		code := run(t.Context(), with("-start-ledger", "1", "-batch-size", "2"), &stderr, cp, sink, func(string) (ingest.Source, error) { return src, nil })
		if code != 1 || !strings.Contains(stderr.String(), ingest.HaltInconsistent) {
			t.Fatalf("exit %d, want 1 with %s: %s", code, ingest.HaltInconsistent, stderr.String())
		}
		if len(sink.seqs) != 0 {
			t.Errorf("handled %v from an oversized page; none should be", sink.seqs)
		}
		if _, ok, err := cp.Last(t.Context(), entity.Testnet); ok || err != nil {
			t.Errorf("checkpoint present=%t err=%v, want none", ok, err)
		}
	})
}
