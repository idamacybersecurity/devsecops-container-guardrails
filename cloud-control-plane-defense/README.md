# Zero-Trust Cloud Control-Plane Defense

A LocalStack-based security engineering project for detecting cloud control-plane attacks, attributing multi-hop IAM role assumptions, containing compromised identities, and detecting and remediating unauthorized infrastructure drift.

The project combines event-driven detection, IAM-focused SOAR response, replay-resistant event processing, signed drift baselines, infrastructure policy checks, and automated security regression tests.

## Environment and cost boundary

- Docker and LocalStack for AWS API emulation
- Terraform for infrastructure provisioning and approved configuration
- Conftest / OPA for pre-deployment policy evaluation
- Python 3 and boto3 for detection, response, and drift inspection
- pytest for automated regression and adversarial tests
- OpenSSH `ssh-keygen` for detached Ed25519 baseline signatures

**Cost boundary:** The project is designed and exercised against LocalStack. The intended execution workflow does not require paid AWS resources. Results reported here are LocalStack results unless explicitly stated otherwise.

**Pro entitlement:** The LocalStack containers report edition `pro` because the account is on LocalStack's free 30-day Trial subscription (Billing page, 30 Nov 2026: Trial plan, no stored payment methods, no invoices; trial expiry reported by the containers as 2026-12-17). The auth token is stored only in a gitignored `.env` file on the EC2 host and is not in git history. CI has no `LOCALSTACK_AUTH_TOKEN` secret, so the "Fresh LocalStack Terraform Plan and OPA Gate" job is skipped (Policy as Code run #91, commit 8091467). Enforcement behaviour reported in this repository, for example IAM explicit-deny timing, was measured on this trial entitlement. The trial ends on 17 December 2026; after that date the enforcement demos cannot be re-run on the free Hobby tier. The committed enforcement archive and its SHA-256 values keep the evidence auditable, and no paid plan will be started. Archive: `evidence/enforcement-outputs-20261130.tar.gz`, SHA-256 `de4ae8b54a5ca955a1d01d096855f4c7f71f7a3c4ef7eba79b9b058d7765a613` (verify with `sha256sum -c evidence/enforcement-outputs-20261130.tar.gz.sha256`).

## Architecture and components

| Path | Responsibility |
|---|---|
| `terraform/` | Infrastructure definitions and approved configuration |
| `policies/` | OPA / Rego infrastructure policy checks |
| `detector/cloud_control_plane_detector.py` | CloudTrail/EventBridge event parsing, identity attribution, and anomaly detection |
| `detector/sqs_consumer.py` | SQS event consumption, replay handling, and alert persistence |
| `soar/cloud_soar_responder.py` | Validated, dry-run-by-default IAM containment |
| `drift/drift_reconciler.py` | Signed-baseline verification, live inventory comparison, forensic snapshots, and targeted remediation |
| `tests/` | Automated regression, collector, and security tests |
| `scripts/` | Validation, benchmark, and operational utilities |
| `evidence/` | Runtime results, test evidence, and forensic artifacts |
| `docs/` | Detailed architecture, methodology, results, limitations, and submission report |

## Verified project results

The results below reflect the latest recorded evidence available for this README revision. Focused test counts are subsets of the full suite and must not be added to the full-suite total.

### Automated tests

- Full regression suite: **254 passed** in 82.28 s at commit 6ea8145 (output: `evidence/results/pytest/pytest-full-6ea8145-20261201.txt`).
- Detection and adversarial test module: **100 passed**.
- Replay-protection focused tests: **4 passed**.
- IAM drift test module: **7 passed**.
- KMS drift test module: **5 passed**.
- Live collector test module: **3 passed**.
- Terraform/Rego policy verification: **31 passed**.
- Rego deny-rule mutation campaign: **14/14 mutants killed; zero survivors** in the latest 30 November 2026 run.
  Evidence: `evidence/phase2/gapfill/rego-mutation-20261130T0705Z.txt`.
  The earlier 26 November run recorded 13/14, with `terraform.rego:101` surviving. That historical result is retained at `evidence/phase2/gapfill/rego-mutation-20261126T163424Z.txt`.
  The harness treats any nonzero Conftest exit as a killed mutant, so this is an observed campaign result rather than proof that every mutant failed specifically on a policy assertion.
- `git diff --check` passed during the recorded regression validation.

These results cover detection, event and identity validation, replay handling, IAM inventory collection, KMS policy collection, and CloudTrail/S3 collector behavior.

### Native event-time containment benchmark

The latest native benchmark evidence comprises two ten-run measurements
from 30 November 2026. The unaligned run is the representative result;
the boundary-aligned run is a controlled comparison and must not be treated
as ordinary event-time performance.

#### Latest unaligned run — representative measurement

| Measurement | Result |
|---|---:|
| Verified quarantine runs | 10/10 |
| Event-time-to-verified under one second | 6/10 |
| Median event-time-to-verified | 0.918 s |
| P90 event-time-to-verified | 1.253 s |
| Maximum event-time-to-verified | 1.349 s |
| Median call-to-verified | 0.504 s |
| Maximum call-to-verified | 0.690 s |
| Authorization denied | 10/10 |
| Mean authorization-denial time | 5.128 s |
| Credential-authentication-denied observations | 0/10 |

Evidence:

`evidence/results/native-eventtime/d75b9e8-dirty-native-unaligned-screenshot-20261130-20261130T052716Z.json`

Additional unaligned run A (30 Nov, 04:48 UTC, same method):
`evidence/results/native-eventtime/d75b9e8-dirty-native-unaligned-20261130-20261130T044851Z.json`

#### Latest boundary-aligned run — controlled comparison

| Measurement | Result |
|---|---:|
| Verified quarantine runs | 10/10 |
| Event-time-to-verified under one second | 10/10 |
| Median event-time-to-verified | 0.439 s |
| P90 event-time-to-verified | 0.455 s |
| Maximum event-time-to-verified | 0.505 s |
| Median call-to-verified | 0.4185 s |
| Maximum call-to-verified | 0.485 s |
| Authorization denied | 10/10 |
| Mean authorization-denial time | 4.626 s |
| Credential-authentication-denied observations | 0/10 |

Evidence:

`evidence/results/native-eventtime/d75b9e8-dirty-native-aligned-20261130-20261130T045907Z.json`

CloudTrail eventTime has whole-second precision. Scheduling an attack
close to a whole-second boundary can make event-time-to-verified latency
appear shorter. The aligned result is therefore a controlled comparison,
not the representative performance headline.

Call-to-verified latency measures from the attack API call to verified
quarantine; it is distinct from event-time-to-verified latency.

In both latest runs, authorization was denied in 10/10 checks, while
credential authentication was denied in 0/10 checks. Authorization denial
must not be described as immediate invalidation of already-issued
credentials or STS sessions. LocalStack behavior does not establish live
AWS STS token invalidation.

The separate SOAR-only benchmark is documented below. It measures a
different portion of the workflow and must not be substituted for native
event-to-verified-quarantine latency.

### Synthetic SOAR responder benchmark

The separate ten-run synthetic SOAR benchmark completed **10/10 verified runs**.

| Measurement | Result |
|---|---:|
| Verified runs | 10/10 |
| Mean responder execution | 0.692625 s |
| Maximum responder execution | 0.775812 s |
| Mean synthetic event-to-verified | 0.692646 s |
| Maximum synthetic event-to-verified | 0.775827 s |

Evidence:

`evidence/runtime/soar-ten-run-benchmark-20261125-10of10.json`

This is a synthetic responder benchmark. Its event timestamp is generated at execution time. It is not a native CloudTrail event-to-quarantine measurement and must not be substituted for the native benchmark.

### Live LocalStack drift-mutation tests

The production drift collector and comparison path were exercised against controlled LocalStack API mutations. Each test restored the original configuration and checked recovery to the approved baseline.

| Resource | Controlled mutation | Result |
|---|---|---|
| IAM users | Created an unexpected temporary IAM user | Drift detected; user deleted; inventory restored |
| IAM access keys | Created a temporary user and access key | Drift detected; key and user deleted; inventory restored |
| S3 bucket policy | Added a temporary policy statement | Drift detected; original policy restored |
| S3 encryption | Changed the audit bucket's Bucket Key setting | Drift detected; original configuration restored |
| KMS key policy | Changed a statement identifier without changing permissions | Policy-document drift detected; original policy restored |
| CloudTrail | Disabled log-file validation on the approved trail | Configuration drift detected; setting restored |

These were live API mutation tests against LocalStack, not production AWS tests.

The KMS mutation demonstrates detection of a policy-document change; it does not demonstrate detection of an added dangerous permission.

The CloudTrail mutation changed log-file validation and produced the broader finding `CloudTrail destination, logging, or event-selector drift`. It does not establish detection of every possible trail-target or logging configuration change.

Additional collector-level tests use mocked AWS clients to exercise IAM, KMS, CloudTrail, and S3 API collection behavior. These mocked tests are distinct from the live LocalStack mutations.

### Detection, replay protection, and containment

The detection test suite includes coverage for privilege-escalation and defense-evasion patterns, secret and SSM enumeration, malformed or spoofed identity data, role-session attribution, break-glass handling, multi-hop role chains, event-ID reuse, and benign event sequences.

Replay-protection tests cover replay after cache eviction and process restart, reuse of an event ID with a different payload, event-ledger retention, and legacy-schema behavior.

The SOAR responder is dry-run by default. Execution requires explicit activation. The implementation includes break-glass protections, quarantine verification, and session-revocation policy handling.

### Live quarantine rollback demonstration

A live LocalStack demonstration exercised quarantine and rollback against one uniquely generated, disposable IAM user.

- **25 checks passed; zero failed.**
- Verified quarantine and a non-mutating rollback dry-run.
- Verified the rollback plan targeted only the disposable principal, removed both quarantine policies, and reactivated only the originally active access key.
- Verified restoration of the original access-key states and inline policy.
- Verified audit recording of the operator and reason.
- Verified duplicate rollback rejection without further mutation.
- Verified cleanup and removal of the disposable user.

Evidence:

`evidence/phase2/gapfill/rollback-live-20261127T135152Z.json`

This 25-check demonstration covered one disposable IAM user. It did not
cover shared-role rollback. A separate 30 November 2026 demonstration
exercised shared-role session-revocation rollback with 54 checks passed and
zero failed.

### Shared-role session-revocation rollback

The separate live LocalStack demonstration exercised quarantine and rollback
for a disposable target while temporarily applying session-revocation
policies to the shared developer and CICD roles.

- **54 checks passed; zero failed.**
- Verified both shared roles received the temporary
  `AWSRevokeOlderSessions` policy.
- Verified the target's DenyAll policy was not attached to either shared role.
- Verified original inline policies on both shared roles were restored.
- Verified restoration of the target's original access-key states and policy,
  audit recording, duplicate-rollback rejection, and cleanup.

Evidence:

`evidence/phase2/gapfill/rollback-shared-role-live-20261130T070343Z.json`

The configured break-glass role was absent before and after this test. This
result does not demonstrate protection of an existing break-glass role.
This remains LocalStack validation, not proof of live AWS STS token
invalidation.

### Drift-baseline integrity

The current drift-baseline integrity mechanism uses a detached Ed25519 signature rather than the earlier HMAC mechanism.

The signing workflow was tested across two machines:

1. The approved baseline was signed on the Windows signing workstation using the passphrase-protected Ed25519 private key.
2. The detached signature was transferred separately.
3. EC2 verified the signature using the trusted public-key configuration and signer namespace.
4. The Windows and EC2 baseline files were confirmed identical by SHA-256.

A separate tamper test modified a copy of the baseline and confirmed that signature verification rejected it.

The production baseline and its existing production signature were not modified during the cross-machine signing test.

The actual approved baseline signature was also verified on EC2. All three
verification artifacts (baseline, detached signature, and allowed-signers
file) had mode `0600`; the signature was valid for schema version 1.
Seven focused signature tests passed, including rejection of a tampered
baseline and an untrusted signer.

Evidence:

`evidence/phase2/gapfill/ed25519-detached-verification-20261130T073521Z.json`

### SOAR benchmark evidence preservation

The SOAR benchmark now writes evidence atomically using a temporary file,
file and directory `fsync`, and `os.replace`. Evidence files are created
with mode `0600`. The benchmark persists progress after each completed run
and records interrupted attempts and run counters. A `--preflight-only`
mode validates setup without launching containment runs.

Eight focused tests passed for atomic evidence handling and accurate
benchmark reporting. The historical ten-run performance benchmark was
preserved; it was not rerun as part of this evidence-preservation change.

Implementation and tests:

- `soar/benchmark_evidence.py`
- `scripts/benchmark_soar_10_runs.py`
- `tests/test_benchmark_evidence.py`
- `tests/test_soar_benchmark_reporting.py`

### Autonomous trust-policy attack and containment

A live LocalStack scenario changed a disposable IAM role's trust policy
using `iam:UpdateAssumeRolePolicy`. Independent IAM readback confirmed the
malicious policy. The downstream detector, watcher, and SOAR path then
processed an explicitly labelled local test-adapter event and reached
`QUARANTINE_VERIFIED`. The DenyAll policy, session-revocation policy, and
inactive access keys were independently verified; the original access key
was rejected. The measured event-time-to-verified interval was 0.823 s.

Evidence:

`evidence/results/autonomous/sc3-8ad40fe994-20261130T074832Z.json`

**Qualification:** LocalStack did not emit a native CloudTrail event for this
operation. The scenario used a CloudTrail-shaped event from a local test
adapter, with `native_cloudtrail_delivery_claimed` set to false. It proves
the actual IAM mutation and downstream pipeline behavior, not native
CloudTrail delivery or production AWS event attribution.

## Important limitations and trust boundaries

- LocalStack IAM policy acceptance and readback do not prove that an already-issued AWS STS token is invalidated as it would be in AWS.
- Authorization-denial timing is separate from event-to-verified quarantine latency.
- Native `cloudtrail:StopLogging` event capture and automated SOAR response for that event are not verified. LocalStack accepted the API call, but the expected native event was not observed through the tested event paths.
- The native benchmark does not establish production AWS performance.
- Compromise of the Windows signing workstation or its privileged accounts could expose or misuse the private signing key.
- EC2 stores the baseline, signature, trusted public-key configuration, and verification code. A privileged attacker able to modify the trusted signer configuration or verification code could bypass local verification.
- Searches of selected EC2 locations did not prove that no duplicate private signing-key copy exists on the host.
- The KMS live mutation changed policy-document metadata, not an authorization grant.
- The CloudTrail live mutation changed log-file validation; it did not verify every possible trail-target or logging configuration mutation.
- LocalStack testing does not replace validation in a controlled AWS account. AWS-specific behavior, permissions, event delivery, and credential revocation semantics require separate real-AWS validation.

## Validation commands

Run commands from the repository root. These commands assume the project virtual environment and LocalStack environment have already been configured.

Full regression suite:

```bash
~/ccpd-venv/bin/python -m pytest -q
```

Detection and adversarial tests:

```bash
~/ccpd-venv/bin/python -m pytest -q tests/test_cloud_control_plane_defense.py
```

Replay-protection focused tests:

```bash
~/ccpd-venv/bin/python -m pytest -q tests/test_sqs_consumer.py -k 'replay_after_cache_eviction or replay_after_restart or same_event_id or event_ledger'
```

IAM drift tests:

```bash
~/ccpd-venv/bin/python -m pytest -q tests/test_drift_reconciler_iam.py
```

KMS drift tests:

```bash
~/ccpd-venv/bin/python -m pytest -q tests/test_drift_reconciler_kms.py
```

Live collector tests:

```bash
~/ccpd-venv/bin/python -m pytest -q tests/test_drift_reconciler_live_collectors.py
```

Terraform/Rego policy verification:

```bash
conftest verify --policy policies
```

Rego deny-rule mutation campaign:

```bash
~/ccpd-venv/bin/python scripts/rego_mutation_check.py
```

Patch whitespace validation:

```bash
git diff --check
```

Native event-time benchmark:

```bash
~/ccpd-venv/bin/python scripts/benchmark_native_eventtime.py --runs 10 --timeout 60 --observation-window 15 --label native-unaligned-20261130
```

Benchmark execution interacts with the configured LocalStack environment and creates runtime evidence. Review the environment and queues before running it again.

## Project report and evidence

The detailed project report is:

`docs/Zero-Trust-Cloud-Control-Plane-Defense-Report.md`

The `evidence/` directory contains benchmark outputs, test artifacts, drift-mutation evidence, and supporting runtime records.

Consult the report for detailed methodology, evidence references, timing definitions, implementation details, and submission status.

This README summarizes recorded results. It does not claim that every Phase 2 evaluation requirement or every real-AWS validation scenario is complete.

## Finding closure

The seven findings from the earlier review are mapped to commits and evidence files in `docs/FINDING-CLOSURE.md`.

## Evidence index

| Folder | Contents |
|---|---|
| `evidence/results/native-eventtime/` | Native CloudTrail eventTime benchmark JSON files (26 to 30 November), including the three 30 November runs; `invalid-leaked-consumers/` holds invalid sets kept as evidence |
| `evidence/results/autonomous/` | Autonomous Scenario 1 and 2 results, enforcement-lag probes |
| `evidence/results/bare-boto3-deny/` | Bare boto3 deny-timing test run outside the responder |
| `evidence/results/pytest/` | Saved full pytest output with commit hash and date |
| `evidence/phase2/gapfill/` | Rego mutation outputs, live rollback records, Ed25519 verification, scenario outputs |
| `evidence/phase2/fix-6/` | Hobby versus Pro IAM enforcement tests |
| `evidence/phase2/a6_a7_baseline/` | Drift baseline, Terraform plan and state checksums, regression outputs |
| `evidence/phase2/auto_soar/`, `bypass_campaign/` | Checkpoint and identity-bypass regression outputs |
| `evidence/phase2/native_isolated_20261124T141949Z/` | Isolated native benchmark output and findings |
| `evidence/runtime/` | SOAR benchmark and forced-failure files; most other runtime files are git-ignored |
| `evidence/forensic-snapshots/`, `transcripts/` | Forensic snapshots and terminal transcripts |
| `evidence/enforcement-outputs-20261130.tar.gz` | Archive of the enforcement outputs; checksum in the `.sha256` file next to it |

Large JSON files in `evidence/phase2/` and `evidence/results/` are raw benchmark dumps; the numbers quoted in the reports come from the files named in each report table.

<!-- FIX5-DEC2026-START -->
## Fix 5 — Ten clean autonomous Scenario 1 runs (2 December 2026)

Ten committed Scenario 1 execution records report `verified: true` and
`QUARANTINE_VERIFIED`. Each record reports an empty `modified_tracked_files`
list.

- Verified runs: **10/10**
- Mean event-to-verified: **4.833s**
- Median event-to-verified: **4.873s**
- Fastest: **3.433s**
- Slowest: **6.474s**

### Run-by-run results

| Run | Execution commit | Result | Event-to-verified |
|---|---|---|---:|
| 1 | `0329777` | QUARANTINE_VERIFIED | 3.433s |
| 2 | `0329777` | QUARANTINE_VERIFIED | 5.772s |
| 3 | `0329777` | QUARANTINE_VERIFIED | 4.139s |
| 4 | `0329777` | QUARANTINE_VERIFIED | 4.606s |
| 5 | `0329777` | QUARANTINE_VERIFIED | 5.570s |
| 6 | `0329777` | QUARANTINE_VERIFIED | 5.139s |
| 7 | `0329777` | QUARANTINE_VERIFIED | 5.435s |
| 8 | `0329777` | QUARANTINE_VERIFIED | 6.474s |
| 9 | `e2a9e6f` | QUARANTINE_VERIFIED | 4.215s |
| 10 | `e2a9e6f` | QUARANTINE_VERIFIED | 3.546s |

The harness grants a temporary `iam:AttachRolePolicy` permission scoped to
the individual test target role. The permission is removed during cleanup.
The records report no cleanup problems and confirm restoration of the shared
roles to their original state.

The evidence verifies quarantine readback, including explicit-deny policy
installation, session-revocation policy installation, and inactive access
keys. It does **not** prove that LocalStack enforces revocation of already
issued sessions: the recorded post-quarantine session probe still worked
in the emulator.

Evidence files:
- `evidence/results/autonomous/sc1-0329777-20261202T130128Z.json`
- `evidence/results/autonomous/sc1-0329777-20261202T130148Z.json`
- `evidence/results/autonomous/sc1-0329777-20261202T130207Z.json`
- `evidence/results/autonomous/sc1-0329777-20261202T130227Z.json`
- `evidence/results/autonomous/sc1-0329777-20261202T130249Z.json`
- `evidence/results/autonomous/sc1-0329777-20261202T130310Z.json`
- `evidence/results/autonomous/sc1-0329777-20261202T130331Z.json`
- `evidence/results/autonomous/sc1-0329777-20261202T130353Z.json`
- `evidence/results/autonomous/sc1-e2a9e6f-20261202T130003Z.json`
- `evidence/results/autonomous/sc1-e2a9e6f-20261202T130110Z.json`
<!-- FIX5-DEC2026-END -->

<!-- ZERO-COST-TRIAL-START -->
## LocalStack trial, zero-cost boundary and payment confirmation

This project is operated under a **$0 cost constraint**. The LocalStack Pro
edition used for IAM enforcement demonstrations was available through a
30-day trial, with the trial expiry reported as **17 December 2026**.

The LocalStack Billing page was checked on 30 November 2026 and showed the
Trial plan, no stored payment methods, and no invoices. I confirm that I
have not entered payment details or subscribed to a paid LocalStack plan.
I have not authorised or arranged a paid renewal for 17 December 2026, and
I will not add a payment method or upgrade to a paid plan. The project will
not incur a planned subscription charge after the trial expires.

The trial expiry is not represented as a guarantee about LocalStack's
billing platform. The statement above records the account status observed
and my decision not to initiate a paid renewal. After trial expiry, Pro-only
enforcement demonstrations may no longer be available. Existing committed
source code, test results, evidence archives and their SHA-256 checksums
remain available for audit. No paid subscription or cloud spend is required
to retain that evidence.

<!-- ZERO-COST-TRIAL-END -->
