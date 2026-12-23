![SoroSentinel Intel Banner](media/sorosentinel-intel.jpg)

# SoroSentinel Intel

[![CI](https://github.com/SoroSentinel/Sorosentinel-intel/actions/workflows/ci.yml/badge.svg)](https://github.com/SoroSentinel/Sorosentinel-intel/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/SoroSentinel/Sorosentinel-intel/badge)](https://scorecard.dev/viewer/?uri=github.com/SoroSentinel/Sorosentinel-intel)
[![Docs](https://img.shields.io/badge/docs-GitHub_Pages-blue.svg)](https://sorosentinel.github.io/Sorosentinel-intel/)
![Go](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go)
![Stellar](https://img.shields.io/badge/Stellar-Soroban-black)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Intel holds SoroSentinel's evidence and reputation data. It reads Stellar ledger data and runs rule-based detectors. Today these flag look-alike asset codes and home-domain mismatches, and store Scan's contract reports as evidence. Intel keeps the raw evidence behind every signal and publishes the results two ways: a REST API, and an Ed25519-signed snapshot that wallets can check offline.

Intel also owns the schemas the three repos share, and the approved wording that every public statement must come from. It indexes SEP-41 token allowances for Guard's `allowances` command. It ships `toml-lint`, a linter for asset issuers' `stellar.toml` files.

It is part of **SoroSentinel**, security tooling for the Stellar ecosystem. SoroSentinel advises. It never controls the network and never touches private keys.

## Watch it work

[![A 23-second film: the word "verdict" struck through, then one testnet ledger's evidence chain assembling row by row, then the four internal levels Intel never publishes](media/sorosentinel-intel.jpg)](media/sorosentinel-intel.mp4)

No real account, asset or transaction hash appears in it. The issuer is shown shortened, and the ledger number is a public testnet sequence.

The panel is the Phase 1 exit test, as recorded in `docs/runbooks/phase1-exit-test-results-2026-10.md`. It shows:
- one look-alike asset;
- two stored evidence rows;
- the rule that caps automated signals;
- a snapshot signed with Ed25519;
- the public signal a wallet can check for itself.

`snapshot: bad signature` is the error a copy with one entry changed produces; Guard then reports `partial`, never a clean result. The four words struck through near the end are internal levels that never leave Intel. What Intel publishes is `consistent`, `no_signals`, `caution` or `high_caution`.

Music: ["Business Moves Vol. 12"](https://www.ende.app) by Sascha Ende, used under CC BY 4.0.

### The whole flow, end to end

[![An 88-second film: one asset key printed on a run record, issued on testnet, stored as evidence, given a `caution` signal, packed into a signed snapshot, then stopped by Guard as `findings_present`](media/demo-flow.jpg)](media/demo-flow.mp4)

This is Intel and Guard together, run by one command: seven steps, measured at 4 minutes 8 seconds. Every line of product text in the film is verbatim output from the 13:14Z run of `make demo` on 2026-11-01. That run's numbers are in [docs/runbooks/demo-rerun-2026-11.md](docs/runbooks/demo-rerun-2026-11.md) §6. Nothing was mocked up and no screen was redrawn. The accounts are throwaway testnet accounts, shortened to their first and last characters.

Two details in the film are worth reading:
- `"statements": []` is printed with its reason next to it. All twelve wording templates are still drafts, so the renderer refuses to produce a sentence, and the API answers with a level and facts only.
- `not_checked: NC-EXECUTION-TIME` appears on both Guard results, including the control run. Even a clean result lists what was not checked.

The film doesn't show contract WASM scanning, because `make demo` doesn't run it.

The film was recorded on Protocol 29. Testnet moved to Protocol 30 on 2026-11-03. Before #110, ingestion stopped at the first Protocol 30 ledger with an `unsupported protocol version` error; it is built to halt rather than guess at a ledger format it doesn't know. #110 moved to `go-stellar-sdk` v0.8.0 and raised `xdrcompat.MaxProtocol` to 30, following [docs/runbooks/protocol-30-preflight-2026-10.md](docs/runbooks/protocol-30-preflight-2026-10.md). The demo has not been re-recorded since.

Music: ["Business Moves Vol. 9"](https://www.ende.app) by Sascha Ende, used under CC BY 4.0. Sound effects are CC0 from [Kenney.nl](https://kenney.nl) (keyboard set by unicae_games).

## Maintainers

| Maintainer | GitHub | Contact |
|---|---|---|
| Allison | [@Teescom](https://github.com/Teescom) | [GitHub](https://github.com/Teescom) |

## Community

Ask questions and coordinate in [Issues](https://github.com/SoroSentinel/Sorosentinel-intel/issues). The documentation is on the [documentation site](https://sorosentinel.github.io/Sorosentinel-intel/).

## How the pieces fit

| Repo | Language | Role |
|---|---|---|
| [Sorosentinel-intel](https://github.com/SoroSentinel/Sorosentinel-intel) | Go | This repo: evidence, detectors, signals, API, signed snapshot, allowance index, `toml-lint`, shared schemas |
| [Sorosentinel-guard](https://github.com/SoroSentinel/Sorosentinel-guard) | TypeScript | Pre-signing transaction analysis: SDK, `sorosentinel` CLI, MCP server, browser extension, [web playground](https://sorosentinel.github.io/Sorosentinel-guard/) |
| [Sorosentinel-scan](https://github.com/SoroSentinel/Sorosentinel-scan) | Rust | Static triage of deployed Soroban WASM, plus a GitHub Action with SARIF output |

Data flows from Scan to Intel, then through the signed snapshot or API to Guard. The repos only talk through versioned schemas, and Intel owns those schemas.

## Status

v0.1.0 was released on 2026-11-01. The Phase 1 exit test passed on testnet on 2026-10-28: a look-alike asset was flagged, a signed snapshot was published, and Guard warned before signing.

Done:
- Stellar RPC ingestion with checkpoints, gap detection and a single-writer lock per network, on Protocol 30 (`go-stellar-sdk` v0.8.0, #110).
- The asset look-alike and home-domain detectors, with the SSRF-safe fetcher.
- Postgres storage for evidence and verdicts, with a reproducible rule table. Scan reports are stored as evidence.
- `intel-worker`, which publishes an Ed25519-signed snapshot, and the read API, `intel-api`.
- SEP-41 allowance index: approve events from every ingested ledger, exact i128 amounts and a stated coverage window, served at `GET /v1/allowances/{account}` (schema `sorosentinel.allowances/1`, #122).
- `toml-lint`, the `stellar.toml` linter (#123).
- Pre-launch hardening: release tags, rate limits, database TLS, snapshot size cap (#111).
- Alert classification with on-call runbooks, the shared schemas and vectors, and the wording renderer, which refuses unapproved templates.

Not yet done:
- Counsel-approved wording. All templates are drafts, so findings carry facts but no prose (#32).
- A hosted deployment. GCP is chosen (ADR 0006); see #33.
- A signing key held in KMS (#34).
- Three more v1 detectors: issuer flags (#47), trustline spam (#48), and signer and threshold changes (#49).

The [comparison page](https://sorosentinel.github.io/Sorosentinel-intel/comparison.html) explains how SoroSentinel relates to StellarExpert, Assay and other Stellar tools.

## Quick start

You need Go 1.27 or later and GNU Make.

```bash
git clone https://github.com/SoroSentinel/Sorosentinel-intel.git
cd Sorosentinel-intel
make deps
make verify
```

| Command | What it does |
|---|---|
| `make verify` | gofmt check, `go vet`, wordlint, tests, shared vectors, docs drift check |
| `make test` | Unit tests |
| `make lint` | gofmt, `go vet`, wordlint |
| `make test-integration` | Store, pipeline and API tests against a throwaway Postgres 16 (`INTEL_TEST_DATABASE_URL`) |
| `make demo` | The local testnet demo stack (Docker or Colima; see `docs/runbooks/local-demo.md`) |
| `scripts/sync-docs.sh` | Regenerate `AGENTS.md` and push doc copies into the sibling repos |

## Repository layout

| Path | What |
|---|---|
| `schemas/` | Cross-repo contracts (JSON Schema, OpenAPI) and shared test vectors |
| `wording/` | Approved public text templates, attribution block, blocklist |
| `internal/` | Ingestion, detectors, evidence, verdicts, snapshot builder, API, fetcher, wording renderer |
| `migrations/` | Forward-only Postgres migrations, including `0002_allowances` |
| `cmd/intel-ingest/`, `cmd/intel-worker/`, `cmd/intel-api/` | Ingestion, the worker that publishes snapshots, and the read API |
| `cmd/toml-lint/` | The `stellar.toml` linter (see below) |
| `cmd/wordlint/` | Template and blocklist lint, run in CI |
| `cmd/intel-fuzz-seeds/` | Exports deployed contract WASM for Scan's fuzzer (see below) |
| `deploy/` | Docker Compose stack and monitoring for a self-hosted deployment |
| `docs/` | Canonical PRD, architecture, ADRs and agent instructions |

## Lint a `stellar.toml` (`toml-lint`)

For asset issuers. `toml-lint` fetches `https://<domain>/.well-known/stellar.toml` through Intel's SSRF-safe fetcher. It checks what SEP-1 requires that can be observed from the response and the chain: location, the 100 KB cap, the `Access-Control-Allow-Origin` header, `NETWORK_PASSPHRASE`, `ACCOUNTS`, and `[[CURRENCIES]]` entries. With `-rpc`, it also checks each issuer's `home_domain`.

```bash
go run ./cmd/toml-lint -domain example.org -network public -rpc https://<rpc-host>
cat stellar.toml | go run ./cmd/toml-lint -
```

The positional argument `-` reads the `stellar.toml` body from stdin instead of fetching it, with the same 100 KB cap. Response-header checks are reported as not performed; `-domain` is optional in this mode.

| Flag | Meaning |
|---|---|
| `-domain` | The issuer domain to lint (required unless reading from stdin with `-`) |
| `-network` | `public` (default) or `testnet` |
| `-rpc` | Stellar RPC endpoint (https only) for the `home_domain` cross-check; without it, that check is reported as not performed |
| `-reference` | A file of reference domains, one per line, for the look-alike check; without it, that check is not performed |
| `-timeout` | Cap on the whole run, including fetches and RPC calls |
| `-as-of` | RFC 3339 instant recorded as `as_of` (default: now, read once) |
| `-json` | Print one JSON line instead of indented JSON |

The output is structured JSON only: check ids and facts. No wording template exists yet for these observations, so the command prints no sentences. Exit codes follow the CLI's: 0 no issues, 1 findings, 2 usage or input, 3 partial (a check was not performed), 4 unanalyzable, 5 configuration.

## API response caching

JSON responses use `application/json; charset=utf-8` and
`X-Content-Type-Options: nosniff`. Entity, allowance and error responses use
`Cache-Control: no-store`. Published snapshots retain their existing cache
lifetimes: 60 seconds for `latest`, and one year with `immutable` for a version.

Both snapshot routes return an `ETag` derived from the checked snapshot bytes.
Send it in `If-None-Match` on later GET requests; a matching validator returns
`304 Not Modified` with an empty body and the same ETag and cache policy.
Missing or rejected snapshot files still return an error before conditional
request handling.

## Contract WASM for Scan's fuzzer

Scan can't fetch anything: it has neither an HTTP client nor the Stellar XDR
definitions, and Intel already has both. `cmd/intel-fuzz-seeds` pages ledger
metadata over Stellar RPC, extracts each `ContractCode` entry's WASM, and writes
`<sha256>.wasm` files for `make fuzz` in
[Sorosentinel-scan](https://github.com/SoroSentinel/Sorosentinel-scan):

```bash
go run ./cmd/intel-fuzz-seeds -out ../Sorosentinel-scan/fuzz/seeds/scan -span 5000
```

It refuses a network whose passphrase it doesn't know. It halts on a ledger gap
or on XDR this build can't decode exactly, caps the output size and module
count, and writes only public ledger data, into a gitignored directory. On SDF
testnet on 2026-10-28 it found 73 distinct modules (1.1 MB) in 3,000 ledgers, so
use a wide `-span`. The files are parser inputs, not evidence or verdicts, and
each is re-checked against the hash in the ledger entry it came from.

## Contributing

Every issue is labelled by difficulty, type and area, and `good first issue` is the place to start. Comment on one to be assigned, then follow [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md). Every PR must pass `make verify`. AI coding agents must follow [AGENTS.md](AGENTS.md).

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in a public issue. This code has **not been audited**.

## Contributors

[![Contributors](https://contrib.rocks/image?repo=SoroSentinel/Sorosentinel-intel)](https://github.com/SoroSentinel/Sorosentinel-intel/graphs/contributors)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
