// Command intel-ingest tails one network from Stellar RPC and extracts the
// Phase 1 detector inputs (ADR 0004). Run exactly one per network.
//
// This is a facts-only debugging tool: the checkpoint is in memory (pass
// -start-ledger on every start) and facts are only counted in the log. The
// production path, with the Postgres checkpoint, detectors and snapshot
// publishing, is cmd/intel-worker. It exits non-zero on any halting condition.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest/source/rpc"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/monitoring"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	sink := logSink{slog.New(slog.NewJSONHandler(os.Stderr, nil))}
	code := run(ctx, os.Args[1:], os.Stderr, ingest.NewMemoryCheckpoint(), sink, func(url string) (ingest.Source, error) {
		return rpc.New(rpc.Config{URL: url})
	})
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stderr io.Writer, cp ingest.Checkpoint, sink ingest.Sink, source func(string) (ingest.Source, error)) int {
	flags := flag.NewFlagSet("intel-ingest", flag.ContinueOnError)
	flags.SetOutput(stderr)
	network := flags.String("network", "", "testnet or public")
	rpcURL := flags.String("rpc-url", "", "Stellar RPC endpoint (https)")
	start := flags.Uint("start-ledger", 0, "first ledger when there is no checkpoint")
	page := flags.Uint("page-size", defaultBatchSize, "ledgers per getLedgers call (1-200); the same setting as -batch-size")
	batch := flags.Uint("batch-size", defaultBatchSize, "ledgers per getLedgers call (1-200); bounds how much a backfill pulls at once")
	poll := flags.Duration("poll", 5*time.Second, "wait between polls when caught up")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if *network == "" || *rpcURL == "" || flags.NArg() != 0 || *start > 1<<32-1 {
		flags.Usage()
		return 2
	}
	size, err := batchSize(flags, *page, *batch)
	if err != nil {
		fmt.Fprintln(stderr, "intel-ingest:", err)
		return 2
	}
	log := slog.New(slog.NewJSONHandler(stderr, nil))
	n := entity.Network(*network)
	src, err := source(*rpcURL)
	if err != nil {
		log.Error("ingest: bad config", "err", err)
		return 2
	}
	in, err := ingest.New(ingest.Config{
		Network: n, StartLedger: uint32(*start), PageSize: uint32(size), PollInterval: *poll,
	}, src, cp, sink)
	if err != nil {
		log.Error("ingest: bad config", "err", err)
		return 2
	}
	defer in.Close()

	err = in.Run(ctx)
	if ctx.Err() != nil {
		return 0
	}
	// "alert" is the field the log-based alerting matches on; alert_id and
	// halt_kind say which rule it is (internal/monitoring, intel #54). The
	// production worker logs the same id, so one rule covers both commands.
	log.Error("ingest halted", append(monitoring.AlertFields(monitoring.IngestHalt),
		"network", *network, "halt", ingest.IsHalt(err), "halt_kind", haltKind(err), "err", err)...)
	return 1
}

// Bounds of the ledgers-per-request setting: getLedgers serves at most 200, and
// 10 is what mainnet metadata (~2.9 MB a ledger) was measured to tolerate.
const (
	defaultBatchSize = 10
	maxBatchSize     = 200
)

// batchSize resolves -batch-size and its older name -page-size, which are one
// setting. Passing both with different values is an error rather than a silent
// pick, and a value outside 1-200 is refused before any source is built.
func batchSize(flags *flag.FlagSet, page, batch uint) (uint, error) {
	set := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { set[f.Name] = true })
	name, size := "-batch-size", batch
	switch {
	case set["page-size"] && set["batch-size"] && page != batch:
		return 0, fmt.Errorf("-page-size %d and -batch-size %d disagree; they are the same setting, pass one", page, batch)
	case set["page-size"] && !set["batch-size"]:
		name, size = "-page-size", page
	}
	if size < 1 || size > maxBatchSize {
		return 0, fmt.Errorf("%s %d is outside 1-%d", name, size, maxBatchSize)
	}
	return size, nil
}

// haltKind names the stop condition, falling back to a label that still alerts.
func haltKind(err error) string {
	if k := ingest.HaltKind(err); k != "" {
		return k
	}
	return "unclassified"
}

// logSink logs counts only: no addresses or untrusted strings in logs.
type logSink struct{ log *slog.Logger }

func (s logSink) Ledger(_ context.Context, f ingest.LedgerFacts) error {
	s.log.Info("ledger", "network", f.Network, "seq", f.Sequence,
		"assets", len(f.Facts.Assets), "home_domains", len(f.Facts.HomeDomains))
	return nil
}
