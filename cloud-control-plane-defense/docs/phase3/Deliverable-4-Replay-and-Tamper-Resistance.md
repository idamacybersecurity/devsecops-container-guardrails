# Phase 3 — Deliverable 4: Replay and Tamper Resistance

## 1. Objective

Validate that repeated, conflicting, reordered, modified, or truncated event
and response records cannot silently bypass replay detection or integrity
verification.

This deliverable focuses on three boundaries:

1. Detector event identity and replay state.
2. Durable SQS event deduplication.
3. Watcher checkpoint and action-log integrity.

Validation was performed through automated tests in the local development
environment. This is not a claim of validation against a live AWS account.

## 2. Detector event identity

The detector calculates a SHA-256 fingerprint from the parsed event and
associates that fingerprint with the event ID.

The detector now:

- Suppresses an exact replay of an already processed event.
- Rejects reuse of an event ID when the new event payload differs.
- Rejects previously seen IDs that have no verifiable fingerprint.
- Persists event fingerprints with detector state.
- Validates that persisted fingerprints correspond exactly to the persisted
  event IDs and have the expected hexadecimal SHA-256 representation.
- Enforces the configured deduplication limit for retained IDs and
  fingerprints.

### State compatibility

The detector state schema was increased to version 2. Schema-v1 state is
rejected because the old state does not contain fingerprints that can verify
the identity of previously processed events.

This is an intentional fail-closed compatibility decision. Existing v1
detector state must not be silently accepted as if its historical event IDs
were verified.

## 3. SQS event ledger

The durable SQLite ledger now enforces one fingerprint per event ID.

The ledger:

- Uses `event_id` as its primary key.
- Treats an event with the same ID and fingerprint as a replay.
- Raises an event-ID collision error when the ID exists with a different
  fingerprint.
- Migrates the previous composite-key schema transactionally.
- Refuses migration if an event ID has conflicting historical fingerprints
  or the existing schema is unsupported.
- No longer expires records after 14 days.

The SQS collision regression verifies that a conflicting message does not
create another alert, mutate the detector's seen-ID state, or get acknowledged
by the consumer.

### Retention trade-off

Ledger records are retained indefinitely to avoid making old event IDs
replayable merely because a retention period elapsed. This increases storage
over time. Operational maintenance, backup, capacity monitoring, and any
future archival policy must preserve the one-ID/one-fingerprint guarantee.

## 4. Watcher checkpoint integrity

Watcher checkpoints are authenticated using HMAC-SHA256.

The integrity key:

- Contains 32 random bytes.
- Is created with restrictive owner-only permissions.
- Is stored separately from the checkpoint data.
- Is required to verify an existing checkpoint.
- Is not silently regenerated when an existing checkpoint's key is missing.

Checkpoint writes use a temporary file, flush and fsync the file, atomically
replace the destination, apply restrictive permissions, and fsync the parent
directory.

A modified checkpoint payload or missing integrity key is rejected.

## 5. Watcher action-log integrity

Action-log records are authenticated with HMAC-SHA256 and linked through a
previous-record hash.

An independently authenticated anchor records:

- The number of verified records.
- The hash of the final record.

Verification checks each record's authentication and chain position, then
checks the anchor's authentication, record count, and final hash.

The regression tests cover:

- Modified or forged signed records.
- Reordered records.
- Deleted middle records.
- Suffix truncation.
- Truncation to an empty log.
- Missing anchors.
- Modified anchors.
- A crash after a record has been appended but before the anchor is updated.

### Crash-window behavior

The action log is appended and fsynced before its anchor is updated. If anchor
writing fails after the append, the previous anchor no longer matches the
log. Verification rejects the log with an anchor mismatch.

This is deliberate fail-closed behavior. The implementation does not silently
rebuild an anchor from an unverified log. Recovery requires an explicit,
controlled investigation and restoration procedure using trusted evidence.

## 6. Regression evidence

The final full-project test run completed successfully:

- **300 passed**
- **59.75 seconds**
- `git diff --check` clean before the final full-suite run.

The D4-specific regression coverage includes:

| Area | Verified behavior |
|---|---|
| Detector | Exact replay suppression |
| Detector | Replay suppression across restart |
| Detector | Event-ID collision rejection without state mutation |
| Detector state | Fingerprint validation and schema compatibility |
| SQS | Exact replay suppression after cache eviction and restart |
| SQS | Conflicting event ID rejected without acknowledgement |
| SQS ledger | Legacy schema migration |
| SQS ledger | Retention beyond 14 days |
| Watcher action log | Modified, reordered, and deleted records rejected |
| Watcher anchor | Suffix and empty-log truncation detected |
| Watcher anchor | Missing or tampered anchor rejected |
| Watcher crash window | Stale anchor detected after append-before-anchor failure |
| Watcher checkpoint | Modified payload and missing key rejected |

The complete project test suite is the reported test count. The table above
summarizes D4 coverage; it is not a claim that each row represents exactly one
test.

## 7. Security limitations and operational considerations

This implementation improves detection of replay and unauthorized changes
within the tested local execution model. It does not establish protection
against every attacker or deployment condition.

In particular:

1. The integrity key and its associated data are stored on the same host.
   An attacker with sufficient host-level privileges who can obtain or replace
   the key and associated files may defeat these integrity checks.
2. HMAC provides integrity and authenticity relative to possession of the
   secret key; it does not provide independent remote attestation.
3. The SQS ledger grows because event IDs are no longer automatically expired and are never pruned. A local measurement with the real schema (100,000 UUID-style event IDs, evidence/phase3/followup/ledger-growth-measurement.txt) gave about 196 bytes per event, or about 187 MB per million events. Deleting old records would let an old event ID be replayed, or reused with a different payload, after it expired, so operators should monitor the ledger file size, plan capacity from this figure, and archive or rotate it only under a controlled procedure that accepts the loss of replay protection for the archived period.
4. Detector schema-v1 state is not transparently migrated.
5. An interrupted action-log/anchor update causes fail-closed verification.
   Recovery is an operational procedure, not an automatic repair.
6. These results come from automated local tests. No live AWS deployment,
   production workload, or external attacker assessment is claimed.

## 8. Evidence inventory

Durable evidence for this deliverable consists of:

- This technical report.
- `evidence/phase3/deliverable-4/verification-summary.json`
- `evidence/phase3/deliverable-4/sha256-manifest.txt`
- The D4 implementation and regression tests referenced by the manifest.
- The final full-suite screenshot, to be added to the evidence inventory
  after its file is supplied and its repository path is confirmed.

Screenshots are supplementary evidence. They do not replace test output,
machine-readable results, source files, or cryptographic hashes.

## 9. Conclusion

D4's local regression suite verifies detector event-ID fingerprint binding,
durable SQS collision rejection, authenticated watcher checkpoints, chained
action-log integrity, anchor-based truncation detection, and fail-closed
behavior during the tested append/anchor crash window.

The result is a tested improvement in replay and tamper detection within the
local environment. It should not be represented as proof of complete
production or real-cloud security readiness.
