# Phase 3 Final Report — Detection Assurance and Real-Cloud Readiness

**Repository:** `cloud-control-plane-defense`
**Branch:** `phase3-adversary-matrix`
**Environment:** isolated project worktree; LocalStack-based testing; Python environment `~/ccpd-venv`
**Assessment date:** 2026-12-03

## 1. Executive summary

Phase 3 implements and tests adversary-emulation coverage, fixture-based detection metrics, responder safety controls, replay/tamper protections, and a zero-cost real-cloud validation runbook. Following the eight post-matrix detection remediations, the latest recorded full-project regression passed **383 tests in 75.58 seconds**. Earlier milestone results are retained in their respective deliverable sections. This is local automated evidence, not proof of production or live-AWS readiness. No paid account or AWS resources were created or used.

## 2. Scope and evidence approach

The work follows the six Phase 3 requirements: (1) adversary emulation matrix, (2) detection quality metrics, (3) responder safety, (4) replay/tamper resistance, (5) real-cloud readiness runbook, and (6) consolidated report and repository evidence. Machine-readable fixtures, results, test transcripts, and SHA-256 manifests are the primary evidence. Screenshots are supplementary.

## 3. Deliverable 1 — Adversary emulation matrix

**ATT&CK version.** Technique IDs follow MITRE ATT&CK Enterprise v20 (v20.1, released 5 November 2026). The T1685 and T1686 IDs were introduced in v19 (April 2026); earlier versions list the same techniques as T1562.008 (Disable or Modify Cloud Logs) and T1562.007 (Disable or Modify Cloud Firewall).

The matrix contains 12 ATT&CK for Cloud technique scenarios and 18 CloudTrail-shaped event records, with expected detection/response and explicit coverage outcomes.

| ATT&CK ID | Technique | Observed result | Coverage |
|---|---|---|---|
| T1098.003 | Additional Cloud Roles | HIGH `iam_privilege_escalation`; watcher eligible | Detected |
| T1548.005 | Temporary Elevated Cloud Access | INFO role telemetry and HIGH `privileged_role_chain`; watcher eligible | Partial; project-specific role-name heuristic |
| T1078.004 | Cloud Accounts | INFO `role_assumption` | Telemetry only |
| T1685.002 | Disable or Modify Cloud Logs | CRITICAL `defense_evasion`; watcher eligible | Detected |
| T1686.001 | Cloud Firewall | No alert | Not detected |
| T1578.003 | Delete Cloud Instance | No alert | Not detected |
| T1136.003 | Cloud Account | No alert | Not detected |
| T1098.004 | SSH Authorized Keys | SendSSHPublicKey proxy event; no alert | Not detected; proxy limitation |
| T1555.006 | Cloud Secrets Management Stores | HIGH `secret_enumeration_burst`; watcher eligible | Detected |
| T1110.003 | Password Spraying | Failed logins across users; no alert | Not detected |
| T1552.001 | Credentials In Files | S3 GetObject `.env`; no alert | Not detected |
| T1098.001 | Additional Cloud Credentials | HIGH `iam_privilege_escalation`; watcher eligible | Detected |

The matrix intentionally does not claim broad ATT&CK coverage. Several techniques produce telemetry only or no alert; the SSH scenario uses a proxy event and does not establish native provider event coverage.

**Reconciliation with the current implementation.** The table above is the historical matrix as recorded. Section 3.1 records the later remediations, and Section 4 scores the current detector. Three labels changed in practice: T1548.005 is still a project-specific role-name heuristic (not effective-permission analysis); T1078.004 detects only where expected-caller relationships are configured and is otherwise INFO telemetry; T1136.003 now produces a MEDIUM alert but is scored as a miss because the metric counts HIGH and CRITICAL only. The "Not detected" rows for T1686.001, T1578.003, T1110.003, T1098.004 and T1552.001 describe the original matrix, not the current detector.

**Evidence:** `docs/phase3/Deliverable-1-Adversary-Emulation-Matrix.md`; `evidence/phase3/deliverable-1/fixtures/adversary-matrix-fixtures.json`; `tests/test_phase3_adversary_matrix.py`; `evidence/phase3/deliverable-1/SHA256SUMS`.

### 3.1 Post-matrix detection remediation

After the original adversary-emulation matrix was recorded, eight detection gaps were addressed. The original matrix above remains a historical record of the earlier assessment; the following table records the subsequent implementation.

| ATT&CK ID | Remediated detection | Implemented behavior and boundary |
|---|---|---|
| T1548.005 | Temporary Elevated Cloud Access | Project-specific privileged AssumeRole-chain heuristic. It does not evaluate effective IAM permissions or provide comprehensive privilege-escalation coverage. |
| T1078.004 | Cloud Account Access | Checks successful role assumptions against configured expected caller relationships and preserves originating-user attribution. |
| T1686.001 | Cloud Firewall Modification | Detects supported security-group ingress, egress, and rule modifications. Unrestricted public ingress through AuthorizeSecurityGroupIngress or ModifySecurityGroupRules is HIGH; unrestricted egress and other supported modifications are MEDIUM. |
| T1578.003 | Cloud Instance Termination | Detects supported cloud instance termination activity. |
| T1136.003 | IAM User Creation | Detects CreateUser activity and distinguishes successful from attempted operations. |
| T1098.004 | SSH Public-Key Delivery | Detects EC2 Instance Connect SendSSHPublicKey attempts and outcomes, with validated instance and OS username attribution. This does not prove persistent modification of an instance's authorized_keys file. |
| T1110.003 | Password Spraying | Correlates failed AWS ConsoleLogin events involving at least three distinct valid usernames from the same valid source IP and AWS account within a configurable five-minute default window. IPv6 sources are grouped by /64 prefix so rotating addresses inside one prefix are still correlated. The tracking table holds up to 10,000 account/source pairs (configurable); expired entries are evicted first, a live entry is evicted only when every tracked source is still inside the window, and each such eviction is counted. State is held in memory and is lost when the detector restarts. |
| T1552.001 | Credentials in Files | Detects successful S3 GetObject requests for objects matching configured credential-oriented filename patterns. It records a category and SHA-256 fingerprint rather than exposing the object key. Covered names include .env and *.env files, credentials files (.json, .yaml, .yml, .toml, .csv), AWS access-key exports (credentials.csv, accessKeys.csv, rootkey.csv), .pgpass, .netrc, SSH private-key names (including .pem, .key, .ppk), service-account.json, terraform.tfstate, *.tfvars, secrets.* files and kubeconfig files. Keys containing a NUL byte are ignored. Matching is by filename only: renamed, archived or compressed files, credentials embedded inside other objects, and names outside this set are not detected. |

The full regression suite after these remediations passed **383 tests**. After the second-review fixes (credential-file patterns, the NUL-byte check and the password-spraying state) it passes **412 tests**: 383 plus 22 credential-file tests and 7 password-spraying tests (log: evidence/phase3/followup/full-regression-after-review2.txt). This result is local automated test evidence; it does not establish detection effectiveness against all attack variations or native AWS production traffic.

**Containment boundaries:** T1098.004 public-key delivery, T1110.003 password spraying, and T1552.001 credential-file access are explicitly marked ineligible for automatic containment. The watcher and SOAR responder reject these alert classes for automated quarantine. A credential-oriented filename is an indicator of a potentially sensitive target, not proof that the object contains valid credentials. Password-spraying correlation does not establish that an attempted password was correct or that an account was compromised.

**Evidence:** detector and consumer implementation; Phase 3 adversary-matrix tests and fixtures; watcher and SOAR containment-eligibility tests; recorded full-regression results of 383 passed, then 412 passed after the second-review fixes.

## 4. Deliverable 2 — Detection quality metrics

The reproducible metrics harness uses fixed random seed **20261203**. The recorded dataset contains eight positive fixture sequences and 1,000 synthetic benign sequences (5,000 benign events; 999 unique benign signatures).

| Metric | Recorded result |
|---|---:|
| True positives | 7 |
| False positives | 0 |
| False negatives | 1 |
| True negatives | 1,000 |
| Precision | 1.000 |
| Recall | 0.875 |
| False-positive rate | 0.000 |

The one false negative is T1136.003 (IAM user creation). The detector emits a MEDIUM `iam_account_creation` alert for it, but the metric counts only HIGH and CRITICAL alerts, so under that definition it is scored as a miss. The metric definition was deliberately not changed to improve the figure.

Recorded positive-event latency (seven samples, one per alerting sequence): median **0.18095 ms**, p95 **2.461031 ms**. Benign-event processing latency: median **0.0410085 ms**, p95 **0.064357 ms**.

These figures describe this small synthetic fixture experiment only. Eight positive sequences are insufficient to establish production detection performance; the p95 over seven latency samples is effectively the maximum observed sample, not a stable tail-latency estimate. The zero false-positive result is not evidence of a zero production false-positive rate.

**Evidence:** `docs/phase3/Deliverable-2-Detection-Quality-Metrics.md`; `scripts/phase3_detection_quality.py`; `tests/test_phase3_detection_quality.py`; `evidence/phase3/deliverable-2/detection-quality-results.json`; `evidence/phase3/deliverable-2/SHA256SUMS`.

## 5. Deliverable 3 — Responder safety

Responder safeguards validate protected-principal configuration and prevent quarantine of root, break-glass, and configured protected principals. The committed config/soar.json lists only one break-glass role and an empty protected_principals list, so administrator roles are protected only when they are added to the configuration. The watcher and CLI load the protection configuration. Tests cover the guardrails, dry-run behavior, idempotence, and rollback/restoration paths.

Recorded validation: 80 focused responder tests passed; the full suite at the D3 milestone passed 290 tests; seven drift tests passed; configuration JSON validation and `git diff --check` passed. D3 was committed as `f13e444` (`Add Phase 3 responder safety protections`) on `phase3-adversary-matrix`; the tree was clean at that milestone.

A Terraform state snapshot was used for local inspection only. No live refresh or plan comparison was performed, so it does not prove parity with live AWS resources.

**Evidence:** D3 implementation and tests in the repository; commit `f13e444`.

## 6. Deliverable 4 — Replay and tamper resistance

### 6.1 Detector event identity

Detector state schema is version 2 and binds each processed event ID to a SHA-256 fingerprint of its canonical parsed payload. Exact replays are suppressed. Reuse of an event ID with a different payload is rejected as a collision. State restore validates the fingerprint map and rejects legacy schema-1 state because it has no verifiable fingerprints.

### 6.2 Durable SQS ledger

The SQS ledger stores one fingerprint per event ID and no longer expires processed IDs after 14 days. Exact replay is suppressed; conflicting payload reuse is rejected before detector processing and is not acknowledged. Legacy ledger migration is transactional and fails closed if one old event ID maps to multiple fingerprints. Indefinite retention means ledger growth requires an explicit maintenance/retention strategy.

**Ledger retention and growth.** Records are never pruned. This is deliberate: deleting an old record would let an old event ID be replayed, or reused with a different payload, after it expired, which is the case DEF-1 and DEF-2 close. Each record holds the event ID, a SHA-256 fingerprint and a timestamp. A local measurement with the real schema (100,000 UUID-style event IDs; evidence/phase3/followup/ledger-growth-measurement.txt) gave about 196 bytes per event, or about 187 MB per million events, so growth is slow but has no ceiling. Operators should monitor the ledger file size and plan capacity from this figure. The absence of automatic pruning is listed under Limitations.

### 6.3 Watcher integrity

Watcher checkpoints are authenticated with HMAC-SHA256 and an owner-only integrity key. Action-log records are authenticated and hash-chained; a separately authenticated anchor records the expected count and head hash. Modified, reordered, deleted, truncated, missing-anchor, and tampered-anchor cases fail closed. Checkpoint writes and anchor updates use atomic replacement and filesystem synchronization.

If a crash occurs after an action-log append but before anchor update, verification fails closed. The anchor is not silently rebuilt. Recovery must be an explicit, controlled operator procedure. The key and anchor reside on the same host; this design does not protect against a fully privileged host attacker who can access or replace both.

### 6.4 Regression evidence

Focused detector/SQS/watcher regression: **151 passed**. Full-project regression at the D4 milestone: **300 passed in 59.75s** (superseded by the final 383-test run in Section 3.1). `git diff --check` reported no issues.

**Evidence:** `docs/phase3/Deliverable-4-Replay-and-Tamper-Resistance.md`; `evidence/phase3/deliverable-4/verification-summary.json`; `evidence/phase3/deliverable-4/sha256-manifest.txt`; modified detector, SQS, watcher, and test files.

## 7. Deliverable 5 — Real-cloud readiness runbook

The runbook documents a validation path without creating an AWS account, provisioning resources, or incurring cost. It separates local checks from checks that genuinely require an authorized real AWS account.

Real-cloud-only validation includes native CloudTrail management-event delivery, StopLogging event delivery and caller attribution, STS role-session revocation semantics, AWS IAM authorization/containment behavior, EventBridge-to-SQS delivery, and CloudTrail S3/KMS delivery behavior. These remain unverified assumptions; no live AWS validation was performed.

The current implementation is LocalStack-oriented: configuration uses endpoint `http://127.0.0.1:4566` and account `000000000000`; the SQS consumer has a LocalStack endpoint dependency. A real deployment would require endpoint-agnostic consumer configuration, separate deployment settings, account/region validation, and credential controls. Changing only the endpoint is not sufficient.

The runbook identifies potentially chargeable services and requires explicit cost review before any future real-cloud test. CloudTrail data events/additional copies, S3 storage and requests, customer-managed KMS keys, Secrets Manager, EventBridge, and CloudWatch Logs can incur charges. No real-cloud test should proceed unless authorization, cost, and rollback conditions are established.

**Evidence:** `docs/phase3/Deliverable-5-Real-Cloud-Readiness-Runbook.md`.

## 8. Defects, limitations, and residual risks

- ATT&CK coverage is intentionally incomplete: the original matrix recorded several techniques as not detected or telemetry-only; some were remediated later (Section 3.1), and others remain partial, proxy-based or configuration-dependent.
- Detection metrics use eight positive sequences (recall 0.875, one miss under the HIGH/CRITICAL metric) and synthetic benign traffic; they are not production estimates.
- Credential-file detection (T1552.001) matches filenames only. Renamed, archived or compressed files, credentials embedded inside other objects, and filename patterns outside the covered set are not detected.
- Password-spraying correlation (T1110.003) keeps its state in memory, so a detector restart discards it. Once the 10,000-pair table is full of live entries, a flood of distinct sources can still force out tracked sources (each forced eviction is counted). Attempts spread across many networks, or slower than the correlation window, are not correlated; IPv6 sources are grouped by /64.
- Administrator protection depends on configuration: the committed config/soar.json protects the root principal and one break-glass role and sets protected_principals to an empty list, so administrator roles are not protected until they are added.
- LocalStack cannot establish native AWS event delivery, IAM enforcement, or actual STS session-revocation semantics.
- Real-cloud integration remains unverified; the current SQS consumer is LocalStack-coupled.
- Detector schema-1 state is rejected; migration/replay strategy is required before upgrading any deployment with legacy state.
- SQS deduplication records are retained indefinitely and are never pruned (about 196 bytes per event, about 187 MB per million events); operators must monitor the ledger size and plan capacity (Section 6.2).
- Watcher integrity key and anchor share a host trust boundary; a privileged host compromise is out of scope.
- A crash between action-log append and anchor update intentionally causes fail-closed behavior and requires controlled recovery.
- No paid account, live AWS resource, or real-cloud test was used in this phase.

## 9. Evidence inventory

| Area | Primary evidence |
|---|---|
| D1 matrix | `docs/phase3/Deliverable-1-Adversary-Emulation-Matrix.md`; fixture JSON; pytest tests/log/XML; SHA256SUMS |
| D2 metrics | metrics report; fixed-seed script; result JSON; pytest tests/log/XML; SHA256SUMS |
| D3 safety | responder/watcher/config changes; focused tests; full-suite and drift-test results; commit `f13e444` |
| D4 replay/tamper | D4 report; verification JSON; SHA-256 manifest; detector/SQS/watcher tests |
| D5 readiness | `docs/phase3/Deliverable-5-Real-Cloud-Readiness-Runbook.md` |
| D6 consolidated report | this file |

SHA-256 manifests are evidence only when their listed files are checked with `sha256sum -c` against the current working tree. The final repository commit and clean-tree state must be recorded after final verification; this report does not pre-claim either.

## 10. Overall assessment

The local Phase 3 implementation and automated evidence demonstrate meaningful progress in detection assurance, responder safety, and replay/tamper controls. They do **not** establish production readiness or real-AWS validation. The remaining gaps above must be addressed before making those claims.

**Final repository status:** pending final manifest verification, full regression, commit, and clean-working-tree confirmation.
