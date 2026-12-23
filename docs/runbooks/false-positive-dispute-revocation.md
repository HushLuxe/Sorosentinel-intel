# Runbook: false-positive dispute and revocation

Use this procedure when an entity is under dispute and the review finds that a
published signal should be withdrawn. The goal is to revoke the verdict only
after control is verified, preserve the evidence history, prevent the same
observation from immediately re-triggering, and publish the change promptly.

Related: [`oncall-alerts.md`](oncall-alerts.md),
[`snapshot-publishing.md`](snapshot-publishing.md),
[`docs/ARCHITECTURE.md`](../ARCHITECTURE.md) §4.3,
[`docs/PRD.md`](../PRD.md) §5.1.

## Scope

- Apply to an account, asset, contract or domain dispute.
- Acknowledge the request within 72 hours, even if the review remains open.
- If control or evidence is inconclusive, keep the dispute open and do not revoke.
- Never delete or rewrite evidence or `verdict_events`; both are append-only or
  write-once records.
- Never place a personal token or identity data in a public or log record.

## Checklist

### 1. Open and triage the review

- [ ] Assign an operator and an independent reviewer; record the dispute or
      ticket identifier in the incident note.
- [ ] Record the affected network and canonical entity key.
- [ ] Capture the current verdict: level, status, `disputed`, `rule_id`,
      `ruleset_version`, `as_of`, evidence IDs and generated snapshot version.
- [ ] Preserve the original evidence IDs and fetched artifact hashes.
- [ ] Record the acknowledgement time and the 72-hour target.
- [ ] Mark the verdict disputed through an analyst-only change:
      `SetDisputed(..., disputed=true, actor, reason)`. The reason is internal and
      must not be serialized publicly.

Do not let an engine process set or clear the dispute flag. Do not change the
verdict level as part of opening a dispute.

### 2. Verify domain or issuer control

- [ ] Identify the claim being challenged: the issuer account, asset, contract,
      or published domain named by the detector.
- [ ] Re-fetch the relevant `stellar.toml` through the isolated fetcher, using
      the normal size, timeout, redirect and private-network controls.
- [ ] Store the fetched bytes and SHA-256 hash with the fetch time as review
      evidence. Do not add them to public statements.
- [ ] Generate a single-use challenge value for the review and tell the
      claimant to publish it in the domain's `stellar.toml`.
- [ ] Re-fetch and verify the exact challenge value.
- [ ] Confirm that the challenge belongs to the same domain and that the
      published account, asset or contract fields correspond to the entity under
      review.
- [ ] If verification fails or expires, reject the control claim, keep the
      verdict under review, and record the reason internally.

A matching `stellar.toml` confirms only control and published information. It
is not a determination of trustworthiness. Do not request identity documents
for this v1 process.

### 3. Reproduce and assess the evidence

- [ ] Re-run replay at the stored `as_of`, `ruleset_version` and evidence set.
- [ ] Compare the replayed decision with the current verdict.
- [ ] Separate evidence that was wrong or no longer applicable from genuinely
      distinct evidence.
- [ ] Verify the original ledger sequence or artifact reference for any
      withdrawn observation.
- [ ] Decide whether this is an overturned dispute, a ruleset correction, or a
      separate new finding. Do not use one case's evidence to alter unrelated
      entities.
- [ ] If a second reviewer confirms the overturn, proceed with revocation.

### 4. Suppress the overturned evidence

- [ ] Identify only the exact evidence fingerprints responsible for the false
      detector result.
- [ ] Record those fingerprints as suppressed by an analyst, with the analyst
      actor and an explicit reason such as `dispute overturned: control and evidence reviewed`.
- [ ] Confirm the result by re-running `DecideWithSuppressed` or the equivalent
      approved review path. The identified evidence must not trigger the rule again.
- [ ] Re-check that genuinely distinct evidence remains able to produce a
      finding.
- [ ] Do not add a suppression for the whole entity unless the independent
      review establishes that every relevant finding is withdrawn.

If an implementation has not yet exposed suppression for operators, stop and
use the approved code path rather than editing database rows directly. The
normal next step must be a `SuppressedFingerprints` update plus append-only
audit event through a transaction.

### 5. Revoke and log the transition

- [ ] Revoke with `SetStatus(..., status=Revoked, actor, reason)`. The operation
      requires an analyst actor and a non-empty reason.
- [ ] Resolve the dispute in a separate, follow-up transition with
      `SetDisputed(..., disputed=false, actor, reason)` after the revocation decision.
- [ ] Confirm both changes created `verdict_events` rows. Every row must retain
      the entity, actor, reason, from/to level and status, ruleset version, `as_of`,
      and evidence IDs.
- [ ] Verify that a revoked verdict maps to public `no_signals`; its stored
      internal level and audit history remain available for replay.
- [ ] Do not edit or delete raw evidence, prior verdict events, or public-statement
      history.

### 6. Publish and verify the next snapshot

- [ ] Generate or wait for the next normal snapshot publish. Revoked verdicts
      are excluded from the snapshot by the active-entity filter.
- [ ] Confirm the snapshot version is greater than the previous live version.
- [ ] Verify the generated payload against the pinned public key.
- [ ] Publish only if the signature and network match. Never replace a live asset
      with an older version.
- [ ] Record the snapshot version and `generated_at` in the incident ticket.
- [ ] Check the read API or local store for `status=revoked`, `disputed=false`,
      and public `no_signals` where the entity is queried.
- [ ] Re-run the detector/recompute path to confirm the suppressed fingerprint
      does not re-add the entity to the next snapshot.
- [ ] Notify the claimant of acknowledgement and the snapshot version, using
      approved public text. This procedure does not create or approve new wording;
      text templates must remain counsel-approved.

Target: complete acknowledgement within 72 hours and propagate the revocation
through the next snapshot. If publishing or verification fails, follow
`snapshot-publishing.md` and report the snapshot as not yet applied; do not
state that counterparties were checked.

## Verification record

Keep these values in the internal incident record:

| Item                                   | Record |
| -------------------------------------- | ------ |
| Dispute/ticket ID                      |        |
| Entity network and key                 |        |
| Challenge and verification time        |        |
| Original evidence IDs and fingerprints |        |
| Replay `as_of` and ruleset version     |        |
| Analyst actors and review reason       |        |
| `verdict_events` range or IDs          |        |
| Previous and new snapshot versions     |        |
| Publish and verification time          |        |
| Follow-up result                       |        |
