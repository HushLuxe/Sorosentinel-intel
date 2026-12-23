# Runbook: publishing the signed snapshot

How to generate the snapshot signing key, publish `snapshot-<network>-latest.json`
to a stable URL, rotate the key and revoke it. Written 2026-12-03 for
`BUILD_PLAN_SOLID.md` item S1, step 1: the procedure exists before the three
deployment decisions are taken. Each section that waits on a decision says so:

- **G1** — where the signing key lives
- **G2** — where the worker runs
- **G3** — the public snapshot URL

Related: [`docs/site/verifying-snapshots.md`](../site/verifying-snapshots.md)
(format, signed bytes, verification order), `schemas/snapshot-signing.md`
(approved format version 1), [`oncall-alerts.md`](oncall-alerts.md)
(`SNAPSHOT_SIGN_FAILED`, snapshot heartbeat),
[`false-positive-dispute-revocation.md`](false-positive-dispute-revocation.md)
(dispute revocation and next-snapshot verification),
`internal/pipeline/publish.go` (what the worker writes) and
`internal/snapshot/keyfile.go` (the interim signer).

**Nothing is published yet.** There is no production key, no public URL and no
deployed worker; `docs/site/status.md` records both. Nothing here changes the
snapshot format: format version 1 is approved and stays as it is.

## 0. What the worker writes

Verified in code on 2026-12-03:

| Fact              | Value                                                                                                                                                                      | Source                                                                        |
| ----------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| Files per publish | `snapshot-<network>-<version>.json`, then `snapshot-<network>-latest.json`, each via temp file, fsync and rename                                                           | `internal/pipeline/publish.go` (`VersionedName`, `LatestName`, `writeAtomic`) |
| Version           | the next value from the database per network; it does not reset when the signing key changes                                                                               | `internal/pipeline/publish.go` (`NextSnapshotVersion`)                        |
| Interval          | `-snapshot-interval`, default 5m, minimum 10s                                                                                                                              | `cmd/intel-worker/main.go`                                                    |
| Entries           | 128-bit hashes of canonical keys; a snapshot names no entity                                                                                                               | `internal/snapshot/snapshot.go`                                               |
| Entry cap         | 1,000,000; Guard refuses a larger snapshot as `malformed`                                                                                                                  | `internal/snapshot/snapshot.go` (`MaxEntries`)                                |
| Signing           | plain Ed25519 over the rebuilt payload; one `key_id` and one signature per snapshot                                                                                        | `schemas/snapshot-signing.md`                                                 |
| Key id pattern    | `[a-z0-9-]{1,64}`                                                                                                                                                          | `internal/snapshot/snapshot.go`                                               |
| Key file          | one PEM PKCS#8 Ed25519 block, regular file, at most 4 KiB, mode 0600; anything else is refused with an error that never contains key bytes                                 | `internal/snapshot/keyfile.go`                                                |
| Client max age    | 3600 s default in Guard, marked `TODO: confirm the product value`; `BUILD_PLAN_SOLID.md` proposes 900 s                                                                    | `packages/core/src/intel/snapshot.ts` (`DEFAULT_MAX_AGE_SECONDS`)             |
| Alerts            | a signing failure is its own alert; the heartbeat fires at twice the interval (600 s at the 5 min default), and a second one at half the client max age (1800 s at 3600 s) | `deploy/monitoring/alert-policies.json`, `docs/runbooks/oncall-alerts.md`     |

Publishing is a loop inside `intel-worker`, not a separate job. The worker must
hold the network's writer lock, so run exactly one worker per network.

## 1. Generate the signing key (gate G1)

**Open decision G1:** where the key lives. Recommended default, and the
procedure below: an Ed25519 key generated on the worker host and kept only
there. The private key is never committed, never printed, never stored in
GitHub Actions secrets (CI could then sign snapshots), and never pasted into an
AI tool. The public key and `key_id` are published; nothing else is.

On the worker host, outside the repo:

```sh
install -d -m 700 /var/lib/sorosentinel/keys
cd /var/lib/sorosentinel/keys
openssl genpkey -algorithm ed25519 -out snapshot-2026-12.pem
chmod 600 snapshot-2026-12.pem
openssl pkey -in snapshot-2026-12.pem -pubout -out snapshot-2026-12.pub
# raw 32-byte public key as 64 lowercase hex characters:
openssl pkey -in snapshot-2026-12.pem -pubout -outform DER | tail -c 32 | xxd -p -c 32
```

- The key id is the file stem (`snapshot-2026-12` here): lowercase letters,
  digits and hyphens, at most 64 characters.
- Do not publish the public key from the `.pub` file alone. After the worker
  publishes with this key, verify one real snapshot against the derived key
  (`snapshot.Verify` in Go, or Guard's `checkSnapshot`) and publish the key only
  if that verification passes. A wrong 32 bytes would leave every client at
  `unknown_key`.
- How clients pin it: Guard's `pinnedKeys` is a map from `key_id` to 32 raw
  bytes; the CLI takes `--pin <id>=<64 hex or G…>`. The same map shape is what
  lets a rotation overlap two keys (§4).
- Key loss or host loss is recoverable only by rotation, because the private
  key is not backed up here. Whether an offline backup or an escrow arrangement
  is required is part of G1.

## 2. Publish to the public URL (gates G2, G3)

**Open decision G2:** the worker host. Recommended: one small VM running the
Intel stack (Postgres, ingest, worker). `deploy/docker-compose.yml` is the
testnet demo stack — it signs with a throwaway key generated at startup and is
pinned to testnet — so production needs its own compose values (network
`public`, a real key file, a recent mainnet start ledger), and the database TLS
gaps recorded in `wave/PRELAUNCH_REVIEW_VERIFICATION_2026-11-08.md` fixed
first.

**Open decision G3:** the public URL. Recommended: the host uploads each new
`snapshot-<network>-latest.json` as an asset on a fixed GitHub release named
`snapshot` in this repo, using a fine-grained token limited to `contents:write`.
Clients then fetch:

```
https://github.com/SoroSentinel/Sorosentinel-intel/releases/download/snapshot/snapshot-public-latest.json
```

The token lives on the host, never in CI. The upload step is
`scripts/publish-snapshot.sh` (`cmd/snapshot-verify` checks the file it sends).
Its contract:

1. Take `snapshot-<network>-latest.json` from the worker's `-snapshot-dir`.
2. Verify it with the Go verifier against the published public key. Never
   upload bytes that did not verify.
3. Compare its `version` with the live asset's; upload only if it is higher.
   Never replace the live asset with an older version.
4. Run from a systemd timer or cron on the host, at most once per snapshot
   interval. Never from CI.

The script takes `SNAPSHOT_DIR`, `SNAPSHOT_PUBLIC_KEY` (64 hex), `GH_TOKEN`, and
optionally `NETWORK`, `REPO`, `TAG` and `KEY_ID`. It runs
`go run ./cmd/snapshot-verify` from the checkout by default; on a host without
Go, build the binary once and point `SNAPSHOT_VERIFY` at it. The verifier can
also be used by hand:

```
go run ./cmd/snapshot-verify -file snapshot-public-latest.json -public-key <64 hex>
# network=public version=12 key_id=snapshot-2026
```

A live asset that fails verification is reported and treated as version 0, so
a newer verified file still publishes. The script refuses `CI=true` and exits
non-zero on any failure; a timer that sees a non-zero exit should alert.

The script has an offline test suite: `scripts/publish-snapshot-test.sh` stubs
`curl`, `gh` and the verifier to check that a missing snapshot dir, a failed
verification and a non-increasing version all stop before any upload. It makes
no GitHub API calls.

Clients verify in this order and stop at the first failure: `malformed`,
`revoked_key`, `unknown_key`, `bad_signature`, `network_mismatch`, `rollback`
(when the client stores a `minVersion`), `stale`, `from_future`
(`packages/core/src/intel/snapshot.ts`, `checkSnapshot`). Any failure means the
snapshot is not used at all: counterparties were not checked, the result
carries `NC-COUNTERPARTY-SIGNALS`, and the status is `partial`. A rejected
snapshot is never partially trusted.

## 3. When publishing stops

- **Clients keep the last verified snapshot until it is older than `maxAge`**,
  then show the stale state and stop using it for counterparty checks. Guard's
  default is 3600 s (a `TODO: confirm` in the code) and the proposal in
  `BUILD_PLAN_SOLID.md` is 900 s.
- **Set the interval and `maxAge` together.** If the interval is longer than
  `maxAge`, snapshots go stale between publishes. With the 5 min default
  interval, 900 s leaves three intervals of headroom and 3600 s leaves twelve.
- **Alerts.** `SNAPSHOT_SIGN_FAILED` means the signing call failed, so no
  snapshot exists at all — not a slow publish. The heartbeat alert fires when
  publishing stops or slows beyond twice the interval (600 s at the default).
  `SNAPSHOT_AGE_HALF_MAX_AGE` fires when no snapshot has been published for
  half of the clients' max age (1800 s at 3600 s), the point after which clients
  go stale unless something publishes; its window follows `ClientMaxAge` in
  `internal/monitoring/alerts.go`, so change it with Guard's default.
  Both are described in [`oncall-alerts.md`](oncall-alerts.md); the deploy
  policies are in `deploy/monitoring/alert-policies.json`.
- **A host down for a day** leaves every client stale. Recovery is restarting
  the worker; nothing at the client needs action. Stale is a visible state, not
  a silent fallback.

## 4. Rotation (new key id)

A snapshot carries exactly one `key_id`, and a client accepts only ids it
shipped. Order therefore matters:

1. Generate the new key on the host with a new id (for example
   `snapshot-2027-01`), mode 0600, as in §1.
2. Ship a client release that pins **both** ids (old and new). The old pin stays
   in place.
3. Restart the worker with the new key file and `-signing-key-id`. The next
   snapshot is signed with the new id. The version keeps increasing: it comes
   from the database per network, not from the key.
4. Clients that pin both ids keep working. Clients that pin only the old id
   reject the new snapshots as `unknown_key`, fall to `partial` with
   `NC-COUNTERPARTY-SIGNALS`, and say so — they are never silently checked
   against nothing.
5. After the support window (decided with G1), ship a release that drops the
   old pin. Until that release, a snapshot signed by the old key is still
   accepted, so dropping it is a security step, not cleanup.

Do not hand-edit files to lower a version. Clients that persist `minVersion`
reject an older `version` as `rollback`, and the publisher only ever moves
forward.

## 5. Revoking a key

There is no signed revocation list in format version 1. Two levers exist:

1. **Server side:** stop signing with the key — restart the worker with a
   different key (rotation, §4) or stop publishing. No new snapshot can be
   signed by the revoked key.
2. **Client side:** a shipped build lists the id in `revokedKeyIds`; Guard
   returns `revoked_key` before the pin lookup (`checkSnapshot`). Clients that
   never update keep accepting that key, and the incident notes have to say so
   plainly.

If compromise is suspected: treat snapshots signed by that key from the
compromise time onward as untrusted, and rotate. Ship the new pin (step 2 of
§4) before publishing under the new key — otherwise every client without the
new id rejects the new snapshots as `unknown_key` and every check drops to
`partial`.

## 6. Client states this procedure must produce

From `BUILD_PLAN_SOLID.md` S1. The Guard verifier reasons exist today; the
client fetch paths for the CLI, playground and extension are later steps of
S1 and are not implemented yet.

| State                                                                      | Required behaviour                                                                                                                                                                                  |
| -------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Snapshot has 0 entries                                                     | Accepted. The result shows `generated_at` and the entry count; the status follows the normal rules and `NC-` codes still list what was not checked. An empty list never means no issues were found. |
| Download fails or times out                                                | `partial` with `NC-COUNTERPARTY-SIGNALS` and a banner naming the failure. `check` exits 3; `snapshot fetch` exits 5 (S1 steps 4–6).                                                                 |
| Bad signature, unknown or revoked `key_id`, wrong network, older `version` | Rejected with the matching reason and how to fix it; never used.                                                                                                                                    |
| Stale (older than `maxAge`)                                                | The stale state; counterparty checks are not used.                                                                                                                                                  |
| Oversized or malformed JSON                                                | Rejected before parsing past the size cap (Guard's cap matches `MaxEntries`).                                                                                                                       |
| Publisher host down for a day                                              | Clients show stale; the alerts above tell on-call who acts.                                                                                                                                         |
| Key rotated                                                                | Clients pinning both ids keep working; clients with only the old pin fail loudly with the pin message.                                                                                              |

**Known limits, to repeat wherever clients explain coverage:** the snapshot
covers only what Intel's detectors and analyst reviews have flagged so far.
Coverage per network is on `docs/site/status.md`. Entries are hashes and name
no entity.

### Integrator verification checklist

Before a key-id change reaches production, confirm the integrator can hold all
of these states:

- [ ] A release pins **both** the old and new public-key IDs for the overlap.
- [ ] Revoking or removing the old ID takes effect only after the integrator ships
      the corresponding release; Intel publishes no signed key revocation list.
- [ ] The verifier checks `revokedKeyIds` before `pinnedKeys`, then signature,
      network, persisted version and age, stopping at the first failure.
- [ ] A lower persisted snapshot `version` produces `rollback` and leaves the
      persisted minimum unchanged.
- [ ] An accepted snapshot older than `maxAge` produces `stale`; counterparty
      signals are not used.
- [ ] A snapshot more than the configured future-skew window ahead of `asOf`
      produces `from_future`.
- [ ] Every rejected state produces `partial` with
      `NC-COUNTERPARTY-SIGNALS`, never a clean result.

The integrator-facing explanation and examples are in
[`verifying-snapshots.md`](../site/verifying-snapshots.md).
