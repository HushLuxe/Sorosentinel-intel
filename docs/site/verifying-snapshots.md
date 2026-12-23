---
title: Verifying snapshots
---

# Verifying snapshots

A snapshot is a signed list of flagged entities that a wallet can check offline.
It is the only protection data Guard uses by default, so verifying it is the
first thing an integrator has to get right.

- Format spec: `sorosentinel-intel/schemas/snapshot-signing.md` (format version
  1, approved by the project owner on 2026-10-27; any change needs a new version)
- JSON schema: `schemas/jsonschema/Snapshot.json`
- Go builder and verifier: `internal/snapshot/snapshot.go`
- TypeScript verifier: `packages/core/src/intel/snapshot.ts`
- Test vectors: `schemas/vectors/snapshot_signing.json`, run by Intel's Go tests
  and Guard's contract tests. `schemas/canonical-key.md` says the vectors run "in
  all three repos' CI"; Scan has no vector test, because it never builds a
  canonical entity string — that sentence is the stale part, not the code.

## What a snapshot contains

```json
{
  "format_version": 1,
  "network": "public",
  "version": 1,
  "generated_at": "2026-10-27T00:00:00Z",
  "ruleset_version": "2026.10.1",
  "key_id": "test-key-1",
  "entries": ["<32 lowercase hex chars>", "..."],
  "signature": "<base64>"
}
```

`entries` are not account or contract addresses. Each one is the first 128 bits
of `SHA-256` over the canonical entity string `<network>|<type>|<key>`
(`schemas/canonical-key.md`), written as lowercase hex, sorted ascending, with no
duplicates. A snapshot therefore says "some entity is flagged" without naming it:
a wallet checks membership by computing the hash of the entity it is about to
transact with. The limit is 10,000,000 entries
([ARCHITECTURE](https://github.com/SoroSentinel/sorosentinel-intel/blob/main/docs/ARCHITECTURE.md)
§17 OE4).

## The signed bytes

The signature is **plain Ed25519 (PureEdDSA) over the whole payload**, not over a
digest. The payload is rebuilt from the snapshot's own fields:

```
SOROSENTINEL-SNAPSHOT-V1\n
network:<network>\n
version:<version, decimal>\n
generated_at:<RFC 3339 UTC with seconds>\n
ruleset_version:<ruleset_version>\n
key_id:<key_id>\n
entries:<number of entries, decimal>\n
<entry 1 as 16 raw bytes><entry 2 as 16 raw bytes>...
```

Header lines are ASCII and each value is validated against its schema pattern
first, so none can smuggle a newline. Entries are written as raw bytes, not hex.
The `entries:` count is signed, so dropping or appending an entry changes the
payload. `signature` is the 64-byte signature, standard base64.

Because the signer hashes internally, a provider that only accepts a pre-computed
digest cannot produce this signature. That constraint is what settled the KMS
provider decision — see [ADR 0006](https://github.com/SoroSentinel/sorosentinel-intel/blob/main/docs/adr/0006-gcp-provider-and-kms-signing.md)
and [`status.html`](status.html).

## Verification order

Guard runs these steps and stops at the first failure. The order matters:
the signature is checked before age or network, so an unsigned or forged
snapshot is rejected as `bad_signature`, not as stale.

1. **Parse strictly.** Exactly the eight fields, `format_version` is 1, network is
   `public` or `testnet`, `version` a safe integer ≥ 1, `generated_at` matching
   the RFC 3339 UTC-with-seconds pattern, `ruleset_version` matching
   `NNNN.NN.NN`, `key_id` matching `[a-z0-9-]{1,64}`, every entry 32 lowercase
   hex chars, sorted, unique, at most the entry cap. → `malformed`
2. **Check revocation.** If `key_id` is in the integrator's build-time
   `revokedKeyIds`, reject before key lookup. → `revoked_key`
3. **Find the pinned key.** Look up `key_id` among the public keys the
   integrator shipped in `pinnedKeys` (32 raw bytes each). → `unknown_key`
4. **Decode and verify.** Decode the base64 signature and run Ed25519 verification
   over the rebuilt payload. Any throw from the crypto library is a failure, not
   a pass. → `bad_signature`
5. **Match the network.** A testnet snapshot never protects a mainnet signing.
   → `network_mismatch`
6. **Check persisted version.** If the integrator stores a minimum or last
   accepted version, reject a lower snapshot `version` without updating that
   persisted value. → `rollback`
7. **Check the age.** Compare `generated_at` with the caller-supplied `asOf`.
   Older than `maxAgeSeconds` (default 3600) → `stale`; more than 300 seconds
   from the future → `from_future`.

## What a rejection does

Any failure means **the snapshot is not used at all**. It is never partially
trusted and never downgraded to "some entries might be right". The result's
`snapshotStatus` carries the rejection reason (`stale` is the "protection data
stale" state), and because counterparties were not checked against anything,
`notChecked` includes `NC-COUNTERPARTY-SIGNALS`. The viewer sees that counterparty
signals were not checked — which is a fact, not reassurance. Because any coverage
gap other than execution time makes a result incomplete, an analysis with a
rejected snapshot returns `partial`, never `no_issues_found`; `analyze()` never
reaches the network, and only `analyzeAsync` may ask Intel's API, and only if the
integrator opted in.

Two defaults carry `TODO: confirm the product value`: the 3600-second max age
and the 300-second future skew. They are engineering choices, not reviewed ones.

## Trying it yourself

The vectors file is the shortest path. It carries the input entities, the
snapshot built from them including its signature, the matching public key, and
`payload_sha256` — recomputed independently in Python from the spec text, so a
verifier can check the payload it rebuilds against something other than the Go
code it came from. The file also holds a signing seed: **a fixed test key (32
bytes of `0x07`), used only for vectors, never for a published snapshot.**

The measured end-to-end check is in
`docs/runbooks/phase1-exit-test-results-2026-10.md`: a snapshot built from real
testnet evidence verified with `Verify` OK, and changing one entry produced
`snapshot: bad signature` and the corresponding Guard rejection.

## Signing key status — read this before integrating

- **The snapshot format is approved and implemented. The production signer is
  not.** Intel signs through `internal/snapshot/keyfile.go`, an interim path that
  loads a PKCS#8 Ed25519 PEM from a file the operator chmods to 600. It refuses a
  group- or world-readable file, a non-regular file, and anything over 4 KiB, and
  no error message ever contains key bytes.
- No KMS signer exists yet. ADR 0006 chose GCP Cloud KMS `ec-sign-ed25519` as the
  only provider that can sign this format as specified; the remaining work is the
  deployment decision and the account, not the crypto.
- There is no key revocation list and no delta format, by design for v1. Rotation
  today means the integrator ships a new pinned key set in their own build, which
  is why `pinnedKeys` is a map from `key_id` rather than a single key.
- Nothing is deployed yet, so there is no public snapshot URL and no production
  public key to pin. See `status.html`.

The operator procedure — key generation, publishing, what clients show when
publishing stops, rotation with a two-pin overlap, and revocation — is in
[`docs/runbooks/snapshot-publishing.md`](https://github.com/SoroSentinel/sorosentinel-intel/blob/main/docs/runbooks/snapshot-publishing.md).
It waits on three deployment decisions (key location, worker host, public URL)
and is written so those decisions slot into it.

## Integrator rotation and verification flow

A snapshot contains exactly one `key_id`, and the integrator decides which key
IDs it trusts. Ship pins as a build-time map from `key_id` to 32 raw public-key
bytes, not as a single key. Keep that map and the optional minimum accepted
snapshot version under release control.

### Rotate with a dual-pin overlap

1. Obtain the new public key and assign it a new ID, for example
   `snapshot-2027-01`. Verify the published public key independently of the
   private-key holder.
2. Ship an integrator release that contains both `snapshot-2026-12` and
   `snapshot-2027-01` in `pinnedKeys`. Do not publish a snapshot under the new
   ID until this release is available.
3. The publisher restarts with the new key ID. New snapshots carry
   `snapshot-2027-01`, while their version continues to increase from the
   database and does not restart at 1.
4. Before checking a snapshot, look up `key_id` in the shipped pin set. A key
   outside the set is `unknown_key`; a key listed in the integrator's
   `revokedKeyIds` is `revoked_key`.
5. Verify the Ed25519 signature, network, minimum persisted version, and age in
   order. Never accept a snapshot before those checks pass.
6. After the support window, ship a later release that removes the old pin or
   adds the old ID to `revokedKeyIds`. Only the latter applies to a client until
   that client installs the release.

Clients that shipped both pins keep accepting snapshots signed during the
overlap. Clients that still pin only the old ID reject the new `key_id` as
`unknown_key` and do not use that snapshot.

### Persisted version and age checks

An integrator may persist the latest verified `version` for each network. When
it does, compare the new snapshot with that minimum before using it:

- A lower `version` is a `rollback` and must be rejected. Do not hand-edit or
  lower the persisted version to repair a failed check.
- The latest persisted version may stay unchanged after a rejection.
- A snapshot older than the configured `maxAgeSeconds` is `stale`. Counterparty
  checks are not used after rejection. The current default is 3600 seconds;
  the value is a product setting and is marked `TODO: confirm the product value`
  in the implementation.
- A snapshot more than 300 seconds ahead of the caller-supplied `asOf` is
  `from_future`. The future-skew value is also marked `TODO: confirm` and should
  not be silently widened.
- If publication stops, keep the last verified snapshot only until `maxAgeSeconds`
  has elapsed. Then report the stale state; an empty or missing snapshot does not
  mean that no findings exist.

Any rejection returns `partial` with `NC-COUNTERPARTY-SIGNALS` for that analysis.
A stale, rolled-back, unknown-key, revoked-key, malformed, network-mismatched,
forged, or future snapshot is never partly trusted.
