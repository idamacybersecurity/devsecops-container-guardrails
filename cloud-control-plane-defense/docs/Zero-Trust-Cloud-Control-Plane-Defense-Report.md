# Zero-Trust Cloud Control-Plane Defense

<!-- REV5-UPDATE-START -->
## Rev5 update — what changed since Rev4

Since Rev4, the Phase 2 evidence has been extended with ten committed,
successful autonomous Scenario 1 runs dated 2 December 2026. The records
identify the execution commit for each run, event-to-verified timings,
temporary test-role permission scope, and cleanup/restoration results.
The runner's per-run watcher checkpoint correction is documented below.

The native event-time benchmark was rerun on 2 December using the committed
script at `efe7c2b`. Both the aligned and unaligned ten-run evidence files
record the same script SHA-256 and no modified tracked files. The historical
30 November benchmark measurements remain in the evidence archive, but
their dirty-tree provenance is not represented as equivalent to the
2 December committed runs. The report also records the LocalStack trial's
zero-cost boundary and the observed no-payment-method status.
<!-- REV5-UPDATE-END -->
## Engineering Report and Adversarial Validation

**Environment:** LocalStack on an EC2-hosted development environment
**Cloud spend:** $0.00 target; AWS services emulated locally
**Submission deadline:** Friday, 20 November 2026
**Report status:** Updated evidence-backed engineering report; final evidence audit and PDF export remain outstanding.

---

## 1. Executive summary

This project implements a local cloud control-plane security environment and
defense workflow covering infrastructure policy enforcement, stateful IAM
role-chain attribution, security-event detection, IAM quarantine, and
out-of-band drift remediation.

The latest recorded full automated regression run in the evidence set
passed 254 tests in 82.28 seconds at commit `6ea8145` on 1 December 2026.
Additional Phase 2
validation includes Terraform policy tests, Rego mutation testing, live
LocalStack drift mutations, and a verified quarantine-and-rollback exercise.
Live adversarial exercises demonstrated multi-hop IAM attribution, KMS
rotation defense-evasion detection, S3 bucket-policy deletion detection,
verified IAM quarantine, and remediation of unauthorized security-group and
IAM trust changes.

StopLogging state-transition detection was demonstrated using a separate
independent polling monitor. The monitor observed a disposable trail transition
from IsLogging=true to IsLogging=false and emitted a CRITICAL alert, which was
saved to evidence/transcripts/stoplogging-state-alert.json. Logging was then
restored, and the main audit trail remained enabled. Native StopLogging event
delivery, attacker attribution, and SOAR containment for this alert remain
unverified.

## 2. Architecture

The system has four principal layers:

1. **Infrastructure and policy gate:** Terraform provisions the emulated
   network, IAM, KMS, S3, Secrets Manager, CloudTrail, and event-routing
   resources. Conftest/OPA evaluates planned changes before deployment.
2. **Detection:** The Python detector parses CloudTrail/EventBridge records,
   tracks AssumeRole relationships, applies kill-chain rules, suppresses
   duplicates, and persists detector state.
3. **Response:** The SOAR responder validates alert identity and severity,
   protects the break-glass principal, defaults to dry-run, and supports
   explicit execution of IAM quarantine controls.
4. **Drift remediation:** The reconciler compares live resource state with an
   approved baseline, records forensic snapshots, performs targeted rollback,
   and verifies the restored state.

See `architecture.mmd` for the architecture diagram source.

## 3. Infrastructure and policy enforcement

The Terraform environment includes a VPC with public and private subnets,
security groups, IAM role tiers, KMS, encrypted S3 audit/forensics buckets,
Secrets Manager, CloudTrail, EventBridge, SQS, and a dead-letter queue.

The OPA policy gate is intended to reject wildcard IAM actions, dangerous
privilege-escalation permission combinations, missing encryption controls, and
public security-group ingress. See `OPA-POLICY-SPECIFICATION.md` and the
authoritative Rego source in `policies/`.

The CloudTrail audit trail was observed logging and delivering compressed log
objects to the audit bucket. The audit bucket uses SSE-KMS and a restricted
CloudTrail write policy.

## 4. Stateful detection and attribution

`detector/cloud_control_plane_detector.py` processes CloudTrail/EventBridge
records and maintains state for cross-role AssumeRole attribution. Detection
logic covers:

- IAM privilege-escalation API activity.
- Native defense-evasion event detection for bucket-policy deletion and
  KMS key-rotation disablement.
- Separate independent CloudTrail state polling for StopLogging logging-state
  transitions; this monitor is not native event parsing or SOAR integration.
- High-velocity secret retrieval across distinct resources within a
  30-second window.

The detector validates event structure and timestamps, redacts sensitive
fields, persists state atomically, and suppresses duplicate alerts.

### Multi-hop IAM attack

A compromised developer identity assumed a CI role and attempted a privileged
IAM action. The detector attributed the escalation to the originating
developer identity and generated high-severity alerts. Native CloudTrail
records were replayed into an isolated SQS test queue for consumer validation;
the main security queue was not used for that replay.

The replay demonstrated alert generation and attribution. It should not be
described as proof that every native CloudTrail event was automatically routed
to SQS by LocalStack.

## 5. SOAR containment

`soar/cloud_soar_responder.py` implements dry-run-by-default behavior and
requires explicit `--execute` for mutations. It validates account, event,
severity, caller identity, and break-glass protection before acting.

The implemented containment controls include:

- An inline explicit DenyAll policy.
- STS session-revocation policy using an `aws:TokenIssueTime` condition.
- Deactivation of active IAM user access keys.
- Independent readback of applied IAM controls.

### Verified containment exercises

**KMS rotation attack:** `kms:DisableKeyRotation` was executed using a
disposable attacker identity. A native CloudTrail event was found, the detector
generated an alert, SOAR containment was executed, IAM controls were
independently verified, and key rotation was restored.

**S3 bucket-policy attack:** `s3:DeleteBucketPolicy` was executed using a
disposable attacker identity. Native CloudTrail event ID
`6f06c1d9-68fb-4b27-8d78-125298dceab1` was captured. The detector generated a
critical defense-evasion alert. SOAR executed quarantine, and independent
IAM/S3 verification confirmed the DenyAll policy, session-revocation policy,
inactive access key, and restoration of the original bucket policy.

### Session-revocation qualification

LocalStack accepted and returned the configured IAM policies. This verifies
policy application and readback in the emulator; it does not independently
prove invalidation of an already-issued STS token in the way a live AWS
integration test could.

## 6. Ten-run SOAR benchmark

A new ten-run LocalStack benchmark was executed with independent verification
of the responder's containment controls. All ten runs passed the benchmark
criteria, and all ten completed in under one second.

| Metric | Latest recorded result |
|---|---:|
| Successful runs | 10 / 10 |
| Failed runs | 0 |
| Independently verified runs | 10 / 10 |
| Runs under one second | 10 / 10 |
| Mean responder execution latency | 0.692625 s |
| Maximum responder execution latency | 0.775812 s |
| Mean synthetic event-to-verified latency | 0.692646 s |
| Maximum synthetic event-to-verified latency | 0.775827 s |
| Independently verified controls per run | 3 / 3 |

Evidence file:
`evidence/runtime/soar-ten-run-benchmark-20261125-10of10.json`

SHA-256:
`668bd6de61d9400677834bfa6b5a0a3f7fec758053779075b62708290159ac3a`

### IAM API timing instrumentation

The benchmark recorded 120 IAM API calls across the ten runs. No API-call
errors were recorded.

| IAM operation | Calls | Mean duration | Maximum duration |
|---|---:|---:|---:|
| put_user_policy | 20 | 0.073608 s | 0.214205 s |
| get_user_policy | 40 | 0.068025 s | 0.170501 s |
| list_access_keys | 40 | 0.047276 s | 0.103274 s |
| update_access_key | 10 | 0.046748 s | 0.080389 s |
| get_user | 10 | 0.036982 s | 0.051409 s |

Timing analysis:
`evidence/runtime/soar-iam-api-timing-analysis-20261125.json`

SHA-256:
`a1723bfcbfa4405ea60808d0d68ae42ceecd66228369d719790ade87ff83d4be`

### Measurement qualification

This benchmark measures the LocalStack simulated-alert-to-SOAR responder
execution and independent IAM verification path. Its event-to-verified timer
starts immediately before responder execution; it does not measure native
CloudTrail event generation, delivery, detection, queueing, or real AWS policy
propagation.

The results therefore demonstrate that the tested responder workflow
completed and independently verified its controls in under one second across
ten consecutive LocalStack runs. They do not establish sub-second
native-event-to-attacker-denial performance in live AWS.

The earlier benchmark record
`evidence/runtime/soar-ten-run-benchmark.json` represents a previous run and
should be treated as historical evidence, not as the source for the latest
figures.

## 7. Out-of-band drift and self-healing

`drift/drift_reconciler.py` compares live LocalStack resource state with the
approved baseline and Terraform configuration digest. It supports check-only
and explicit remediation modes, records forensic snapshots, and independently
checks the restored resource state.

### Public ingress injection

An unauthorized public SSH ingress rule was added to the security group.
The reconciler detected the drift, recorded a forensic snapshot, removed the
unauthorized exposure, and verified that public SSH ingress was absent.

### Rogue IAM trust injection

A disposable attacker identity added a rogue trust statement to the Developer
role while preserving the original approved trust statement. The reconciler
reported drift, captured the rogue trust state, restored the approved trust
policy, and independently verified that the live trust matched the baseline.

Forensic snapshot examples:

- `evidence/forensic-snapshots/drift-before-remediation-20261117T170705046237Z.json`
- `evidence/forensic-snapshots/drift-before-remediation-20261117T183849799033Z.json`

### Baseline integrity qualification

The approved drift baseline is protected by a detached Ed25519 signature.
The reconciler verifies the signature with the trusted public key and signer
identity in `evidence/runtime/ccpd-allowed-signers` before accepting the
baseline. It also checks the Terraform configuration digest.

The signing workflow was tested across two machines: the baseline was signed
on the Windows signing workstation using the passphrase-protected Ed25519
private key, and the resulting detached signature was independently verified
on EC2 using the trusted public key. The Windows and EC2 baseline files were
confirmed identical by SHA-256 before signing. The production baseline and
existing production signature were not modified during this test.

This demonstrates cross-machine signature verification, not immunity from
signing-workstation compromise. A compromised Windows account, local
administrator, or SYSTEM process could access the private key or misuse it.
The test also does not prove that no duplicate private-key copy exists on EC2;
searches of selected host locations did not find a matching key, but were not
an exhaustive proof of absence. The private signing key should remain
restricted and protected, and any suspected compromise requires key rotation
and re-signing the approved baseline.

## 8. Adversarial scenario results

| Scenario | Result | Evidence-backed qualification |
|---|---|---|
| 1. Multi-hop IAM privilege escalation | Demonstrated | Role-chain attribution, escalation alerting, and quarantine exercised. Native records were replayed through an isolated queue for consumer validation. |
| 2. CloudTrail defense evasion | Partially demonstrated | Native KMS and S3 policy-deletion events detected and contained. A separate state poller detected StopLogging by observing the trail transition to IsLogging=false and emitted a CRITICAL alert. Native StopLogging event delivery, attacker attribution, and SOAR containment for this alert remain unverified. |
| 3. Out-of-band drift persistence | Demonstrated | Public ingress and rogue IAM trust injected, snapshotted, remediated, and independently verified. |
| 4. Unit and regression suite | Passed | Earlier validation point: 240 pytest tests passed in 59.88 seconds. The later full regression run passed 254 tests in 82.28 seconds at commit `6ea8145` on 1 December 2026, as recorded in the Executive Summary. Separate Terraform/Rego validation is reported in Section 9.5. |

### StopLogging state-transition detection record

A separate monitor was implemented in
`scripts/stoplogging_state_detector.py`. It polls CloudTrail trail status and
compares the observed state with the enabled baseline.

Verified exercise:

1. Created disposable trail `ccpd-stoplogging-state-detection-20261117`.
2. Confirmed baseline `IsLogging=true`.
3. Started the monitor and observed `MONITOR_READY`.
4. Executed `cloudtrail stop-logging` against the disposable trail.
5. The monitor observed `IsLogging=false` and emitted
   `STOPLOGGING_STATE_CHANGE_DETECTED`.
6. The alert recorded severity `CRITICAL`, alert type
   `cloudtrail_logging_state_disabled`, and detection method
   `independent_cloudtrail_state_polling`.
7. Saved alert JSON to `evidence/transcripts/stoplogging-state-alert.json`.
8. Restored logging with `start-logging` and verified the disposable trail
   returned to `IsLogging=true`. The main audit trail also remained enabled.

The alert has `native_cloudtrail_event_id: null`. Earlier attempts to retrieve
a native StopLogging event through CloudTrail event history, S3 log delivery,
and EventBridge did not produce one. A benign S3 control event also failed to
arrive through the tested EventBridge integration.

This demonstrates state-transition detection and recovery, not native
StopLogging event capture, attacker-principal attribution, or automated SOAR
containment for this alert.

## 9. Automated testing

Recorded test outcomes:

- Full pytest regression suite: **254 passed in 82.28 seconds** at commit 6ea8145 (output: `evidence/results/pytest/pytest-full-6ea8145-20261201.txt`).
- Detection and bypass regression module: **100 passed**.
- Replay-protection focused selection: **4 passed**.
- IAM drift tests: **7 passed**.
- KMS drift tests: **5 passed**.
- Live-collector test module: **3 passed**.
- Terraform/Rego policy verification: **31 passed**.
- Rego deny-rule mutation campaign: **14/14 mutants killed; zero survivors**
  in the latest 30 November 2026 run. The recorded output is
  `evidence/phase2/gapfill/rego-mutation-20261130T0705Z.txt`.
  The earlier 26 November run recorded 13/14, with
  `terraform.rego:101` surviving; that historical output is retained at
  `evidence/phase2/gapfill/rego-mutation-20261126T163424Z.txt`.
  The harness treats any nonzero Conftest exit as a killed mutant, so this is
  an observed campaign result rather than proof that every mutant failed
  specifically on a policy assertion.
- `git diff --check`: clean at the recorded validation point.

The focused pytest results are overlapping subsets or targeted modules and
must not be added to the full-suite total. Rego verification and mutation
testing are separate from pytest. These results do not establish exhaustive
code coverage or correctness against every AWS service behavior.

## 10. Security boundaries and known limitations

- LocalStack is an emulator; successful API responses do not prove all AWS
  service-side semantics.
- Native StopLogging event capture remains unverified; independent state-polling detection was demonstrated, but does not attribute the actor or trigger SOAR containment.
- STS token invalidation semantics were not proven against live AWS.
- The SOAR benchmark is not a full native event-to-quarantine benchmark.
- The baseline uses a detached Ed25519 signature created with a
  passphrase-protected signing key on the Windows workstation and verified
  on EC2. The signing workflow was tested across both machines. The EC2
  host stores the baseline, signature, and trusted public-key configuration;
  a privileged attacker able to modify the trusted signer configuration or
  verification code could bypass local verification. The searches performed
  did not establish that no duplicate private-key copy exists on EC2.
- The explicit DenyAll inline policy is an IAM policy attachment; it is not
  represented as a formal permissions boundary.
- The LocalStack-only execution boundary must be maintained to preserve the
  zero-cloud-spend requirement.

## 11. Evidence and submission status

Evidence already recorded includes native CloudTrail event JSON for the KMS
and S3 attacks, detector alert JSON, SOAR execution and independent
verification, drift snapshots, native and SOAR-only benchmark records,
Rego mutation results, shared-role rollback evidence, detached Ed25519
signature verification, and autonomous scenario results. Additional
Phase 2 evidence includes:

- `evidence/phase2/gapfill/rego-mutation-20261130T0705Z.txt`
- `evidence/phase2/gapfill/rollback-shared-role-live-20261130T070343Z.json`
- `evidence/phase2/gapfill/ed25519-detached-verification-20261130T073521Z.json`
- `evidence/results/autonomous/sc3-8ad40fe994-20261130T074832Z.json`

The StopLogging state-polling alert is retained at
`evidence/transcripts/stoplogging-state-alert.json`. The corresponding
monitor is `scripts/stoplogging_state_detector.py`.

The StopLogging exercise also verified restoration of the disposable trail and
confirmed that the main audit trail remained enabled. A screenshot for the StopLogging state-transition exercise has not been
verified in the repository evidence folder. Check the actual submission folder
before claiming screenshot evidence or completing final sign-off. Screenshots
and terminal transcripts must be audited against the submitted artifacts.

## 12. Conclusion

The project demonstrates a functioning local cloud control-plane defense
workflow across infrastructure policy validation, stateful IAM attribution,
alerting, controlled IAM quarantine, forensic drift capture, and targeted
self-healing. The regression suite and ten-run SOAR benchmark passed at the
recorded values.

The report deliberately distinguishes verified behavior from limitations.
StopLogging state-transition detection and restoration were demonstrated using
independent polling, but native StopLogging event capture and SOAR containment
for that alert remain unverified. Live AWS STS revocation semantics and full
end-to-end latency also remain unverified and are not presented as completed
proof.

---

## Appendix A. Phase 2 — Harden, Prove and Extend

### A.1 Scope and execution boundary

Phase 2 extends the existing zero-cost LocalStack-based cloud control-plane
defense implementation. Experiments use the existing host, open-source
components, and the free LocalStack tier. No paid AWS services or paid APIs
are required by the intended test workflow.

Previously submitted Phase 2 items 1–5 remain part of the project evidence.
This section records the additional hardening, adversarial validation,
performance investigation, and evidence gathered during the subsequent work.

### A.2 Autonomous attack and containment validation

The Phase 2 evidence includes autonomous scenario executions covering
cross-principal IAM activity, CloudTrail defense evasion, unauthorized IAM
changes, secrets enumeration, and slow-and-low enumeration.

Scenario results are retained as machine-readable JSON under
`evidence/results/autonomous/`. These records are the source of truth for
individual execution outcomes. A scenario is not considered fully proven
merely because its runner or detection rule exists.

The cross-user access-key containment exercise demonstrated that the
attacker identity could be quarantined without quarantining the victim.
Independent cleanup verification confirmed that disposable test identities
were removed, the isolated queue was empty, and original/test EventBridge
targets were preserved.

Additional evidence covers CloudTrail deletion attempts, SSM parameter
enumeration, and slow-and-low secrets enumeration. Synthetic event tests and
native service-event delivery are distinguished in the underlying evidence;
they must not be treated as equivalent.

### A.3 Session-aware containment and recovery

The Phase 2 implementation extends IAM containment and recovery handling
with session-aware quarantine and rollback support.

A live LocalStack rollback demonstration exercised one uniquely generated,
disposable IAM user. The 25-check run verified quarantine, a non-mutating
rollback dry-run, removal of both quarantine policies, restoration of the
originally active access key and original inline policy, audit recording of
the operator and reason, rejection of a duplicate rollback, and cleanup of
the disposable user. The durable result is
`evidence/phase2/gapfill/rollback-live-20261127T135152Z.json`.

This demonstration did not revoke shared role-chain principals and does not
validate multi-principal rollback. Containment and rollback claims must be
interpreted against the recorded LocalStack tests and independent readbacks.
LocalStack acceptance or readback of an IAM policy does not establish that an
already-issued STS session token would be invalidated in live AWS.

A separate shared-role rollback demonstration was executed on 30 November
2026. The 54-check run exercised a disposable target IAM user and the shared
developer and CICD roles. It verified that temporary
`AWSRevokeOlderSessions` policies were applied to both shared roles, that
the target's DenyAll policy was not attached to those roles, and that their
original inline policies were restored exactly during rollback. It also
verified target-user quarantine, dry-run non-mutation, restoration of the
target's original key and policy state, audit recording, duplicate-rollback
rejection, and disposable-user cleanup.

The durable result is
`evidence/phase2/gapfill/rollback-shared-role-live-20261130T070343Z.json`.
The run passed 54 checks with zero failures. The configured break-glass role
was absent before and after this test; this result must not be interpreted
as a test of protecting an existing break-glass role.

### A.4 Drift detection and integrity protection

Phase 2 extends drift coverage beyond the original public-ingress and IAM
trust-policy demonstrations. The evidence set includes additional IAM,
KMS, CloudTrail, and alternate-path drift work, together with baseline
integrity artifacts.

Historical HMAC integrity artifacts and their validation evidence are
retained under `evidence/phase2/` as records of the earlier implementation.
They are not the current baseline trust mechanism. The current implementation
uses a detached Ed25519 signature, with signing performed on the Windows
workstation and verification on EC2. The cross-machine signing and verification
workflow was tested. The current trust boundary and its limitations are
documented in the Baseline integrity qualification and Security boundaries
sections above.

The actual approved baseline signature was independently verified on EC2.
The baseline, detached signature, and allowed signers file were present with
mode `0600`, and the signature validated for the configured signer identity
and namespace. The baseline schema version was 1. Seven focused signature
tests passed, including acceptance of the valid signature and rejection of
tampered baseline content and untrusted signing keys.

Verification evidence:
`evidence/phase2/gapfill/ed25519-detached-verification-20261130T073521Z.json`.

### A.5 Terraform and policy-as-code validation

Terraform plans, policy validation artifacts, and regression outputs are
retained with the Phase 2 evidence. The policy gate is intended to reject
unsafe infrastructure changes before deployment.

A configured CI workflow or a policy file alone is not proof that every
required negative case has passed. Claims about individual Rego rules,
Terraform plan rejection, and pull-request execution must be supported by
the corresponding recorded test output.

The GitHub Actions LocalStack Terraform Plan and OPA Gate was skipped because CI did not have the `LOCALSTACK_AUTH_TOKEN` secret. This is a workflow execution limitation, not a successful CI Terraform Plan result (Policy as Code run #91, commit `8091467`).

### A.6 SOAR evidence preservation and autonomous trust-policy attack

The SOAR benchmark evidence writer was hardened to write JSON evidence
atomically. It creates temporary files in the destination directory,
restricts evidence permissions to `0600`, flushes and synchronizes the file,
atomically replaces the destination, and synchronizes the parent directory.
Serialization failures preserve existing evidence and clean up temporary
files.

The ten-run SOAR benchmark now persists its initial state, each completed
run, and its final report. It also records interrupted runs and explicit
requested, attempted, completed, passed, failed, interrupted, and not-started
counters. A preflight-only mode validates configuration without executing
containment runs. Eight focused tests passed across the atomic evidence
writer and benchmark reporting modules. The preflight-only check also passed
with evidence permissions set to `0600`. This implementation validation did
not require rerunning the historical ten-run performance benchmark.

Relevant implementation and tests:
`soar/benchmark_evidence.py`,
`scripts/benchmark_soar_10_runs.py`,
`tests/test_benchmark_evidence.py`, and
`tests/test_soar_benchmark_reporting.py`.

On 30 November 2026, a live LocalStack scenario exercised an actual
`iam:UpdateAssumeRolePolicy` mutation against a disposable target role.
Independent IAM readback confirmed the malicious trust policy. The
explicitly labelled local test adapter then supplied a CloudTrail-shaped
event to an isolated SQS input queue, exercising the detector, watcher,
and SOAR containment path.

The pipeline detected the event as HIGH-severity
`iam_privilege_escalation` and reached `QUARANTINE_VERIFIED`. Independent
readback verified the explicit DenyAll policy, session-revocation policy,
and inactive access keys. The original access key was rejected. Measured
event-time-to-verified containment was 0.823 seconds; call-to-verified
containment was 0.984 seconds. Cleanup completed without reported problems.

The durable result is
`evidence/results/autonomous/sc3-8ad40fe994-20261130T074832Z.json`.
The event ID was
`6e477478-e338-4868-893c-99d3d34c76a9`.

**Important qualification:** LocalStack did not emit a native CloudTrail
event for this IAM API operation. The scenario used an explicitly labelled
local test adapter and set `native_cloudtrail_delivery_claimed` to false.
This demonstrates the real IAM mutation and the downstream detection and
containment pipeline, but it does not prove native CloudTrail event delivery
or production AWS event attribution.


### A.7 Native event-to-containment performance

The native-event benchmark is reported separately from the SOAR-only
execution benchmark. The latest committed evidence consists of two
ten-run measurements from 2 December 2026: an unaligned representative
measurement and a controlled boundary-aligned comparison.

#### Latest unaligned run — representative measurement

| Measurement | Result |
|---|---:|
| Benchmark runs | 10 |
| Independently verified quarantines | 10/10 |
| Event-time-to-verified under 1 second | 0/10 |
| Median event-time-to-verified | 3.4065 s |
| P90 event-time-to-verified | 3.622 s |
| Maximum event-time-to-verified | 4.837 s |
| Authorization denied | 10/10 |
| Credential authentication denied | 0/10 |

Evidence:
`evidence/results/native-eventtime/efe7c2b-james-rev5-unaligned-final-20261202T160152Z.json`

#### Latest boundary-aligned run — controlled comparison

A separate ten-run measurement used the optional `--align-to-second`
behavior.

| Measurement | Result |
|---|---:|
| Independently verified quarantines | 10/10 |
| Event-time-to-verified under 1 second | 6/10 |
| Median event-time-to-verified | 0.9825 s |
| P90 event-time-to-verified | 1.094 s |
| Maximum event-time-to-verified | 1.226 s |
| Authorization denied | 10/10 |
| Credential authentication denied | 0/10 |

Evidence:
`evidence/results/native-eventtime/efe7c2b-james-rev5-aligned-final-20261202T161007Z.json`

The unaligned result is the representative event-time performance
measurement. The aligned result is a controlled comparison, not the
ordinary performance headline. CloudTrail eventTime has whole-second
precision; scheduling an attack close to a whole-second boundary can
affect the measured event-time-to-verification interval. Neither run
establishes a universal sub-second response guarantee.

Both evidence files record source revision
`efe7c2b94d98706e33535cc74d078e46664d648b`, no modified tracked files,
and benchmark script SHA-256:

`f9872546c3fd6baf11512f91ded980d48cec4fc53c8b58d76e11ef2442a687ca`

The two evidence JSON files were added to the repository in commit
`ef43f68`. This records the provenance of the 2 December runs; it does
not retroactively validate the historical 30 November measurements
or establish that every evaluator requirement has been satisfied.

`QUARANTINE_VERIFIED` confirms the recorded quarantine readback checks.
Authorization denial is separate from credential authentication denial.
In both latest runs, authorization was denied in 10/10 checks, while
credential authentication was denied in 0/10 checks. These observations
must not be described as immediate invalidation of already-issued
credentials or STS sessions. LocalStack policy readback and authorization
behavior do not establish live AWS STS token invalidation.

The ten-run SOAR-only benchmark in Section 6 recorded a mean responder
execution latency of 0.692625 seconds. It measures a different portion
of the workflow and must not be presented as end-to-end
event-to-verified-quarantine latency.

Detailed methodology, measurements, integrity records, and qualifications are documented in `evidence/phase2/SECTION_B_FINAL_REPORT.md`.

### A.8 Evidence and remaining limitations

Phase 2 evidence is retained in `evidence/phase2/` and
`evidence/results/autonomous/`, including benchmark records, autonomous
scenario results, bypass and regression artifacts, Terraform evidence,
integrity artifacts, and supporting probe output.

The following limitations remain material:

- The earlier 18.167-second end-to-end outlier remains unexplained. The latest 2 December unaligned run achieved 0/10 event-time-to-verified results under one second (median 3.4065 s); the separate boundary-aligned comparison achieved 6/10 (median 0.9825 s), but is not representative of ordinary timing.
- The snapshot experiment does not establish causation.
- LocalStack behavior does not establish all live AWS service semantics.
- LocalStack policy readback does not prove invalidation of an already-issued
  STS token in live AWS.
- Native CloudTrail StopLogging event delivery and automated SOAR containment
  for that native event remain unverified. Independent state-transition
  polling demonstrated detection, but does not establish native event
  attribution or SOAR containment.
- Synthetic event injection is not proof of native CloudTrail event delivery.
- Historical HMAC evidence remains archived, but the current baseline
  integrity mechanism is detached Ed25519 signing. EC2 stores the trusted
  public-key configuration and verification code; a privileged host attacker
  able to modify either could bypass local verification. The searches
  performed did not prove that no duplicate private-key copy exists on EC2.
  Compromise of the Windows signing workstation could also expose or misuse
  the private signing key.

The detailed Phase 2 performance report and evidence records take precedence
for the measurements and individual experiment outcomes. Test totals and
scenario completion claims must be taken from the corresponding captured
test outputs, not inferred from the existence of test files or scripts.

<!-- FIX5-DEC2026-START -->
## Fix 5 — Ten clean autonomous Scenario 1 runs (2 December 2026)

Ten committed Scenario 1 execution records report `verified: true` and
`QUARANTINE_VERIFIED`. Each record reports an empty
`modified_tracked_files` list.

- Verified runs: **10/10**
- Mean event-to-verified: **4.833s**
- Median event-to-verified: **4.873s**
- Fastest: **3.433s**
- Slowest: **6.474s**

### Run-by-run results

| Run | Execution commit | Result | Event-to-verified |
|---|---|---|---:|
| 1 | `e2a9e6f` | QUARANTINE_VERIFIED | 4.215s |
| 2 | `e2a9e6f` | QUARANTINE_VERIFIED | 3.546s |
| 3 | `0329777` | QUARANTINE_VERIFIED | 3.433s |
| 4 | `0329777` | QUARANTINE_VERIFIED | 5.772s |
| 5 | `0329777` | QUARANTINE_VERIFIED | 4.139s |
| 6 | `0329777` | QUARANTINE_VERIFIED | 4.606s |
| 7 | `0329777` | QUARANTINE_VERIFIED | 5.570s |
| 8 | `0329777` | QUARANTINE_VERIFIED | 5.139s |
| 9 | `0329777` | QUARANTINE_VERIFIED | 5.435s |
| 10 | `0329777` | QUARANTINE_VERIFIED | 6.474s |

### Commit sequence and runner change

Runs 1–2 were executed at `e2a9e6f`. This commit changed the Scenario 1
runner to use a per-run watcher checkpoint. The previous shared checkpoint
offset could cause the watcher to skip a newly created alerts file.

Runs 3–10 were executed at descendant commit `0329777`, which added
evidence and did not introduce another runner-code change. All ten runs
therefore used the per-run checkpoint implementation. The change corrected
runner orchestration; it did not change the detector's privilege-escalation
rules or the SOAR quarantine policy.

The harness grants a temporary `iam:AttachRolePolicy` permission scoped to
the individual test target role. The permission is removed during cleanup.
The records report no cleanup problems and confirm restoration of the
shared roles to their original state.

The evidence verifies quarantine readback, including explicit-deny policy
installation, session-revocation policy installation, and inactive access
keys. It does **not** prove that LocalStack enforces revocation of already
issued sessions: the recorded post-quarantine session probe still worked
in the emulator.

Evidence files:
- `evidence/results/autonomous/sc1-e2a9e6f-20261202T130003Z.json`
- `evidence/results/autonomous/sc1-e2a9e6f-20261202T130110Z.json`
- `evidence/results/autonomous/sc1-0329777-20261202T130128Z.json`
- `evidence/results/autonomous/sc1-0329777-20261202T130148Z.json`
- `evidence/results/autonomous/sc1-0329777-20261202T130207Z.json`
- `evidence/results/autonomous/sc1-0329777-20261202T130227Z.json`
- `evidence/results/autonomous/sc1-0329777-20261202T130249Z.json`
- `evidence/results/autonomous/sc1-0329777-20261202T130310Z.json`
- `evidence/results/autonomous/sc1-0329777-20261202T130331Z.json`
- `evidence/results/autonomous/sc1-0329777-20261202T130353Z.json`

## Native benchmark provenance

The historical 30 November native benchmark files remain archived. They
were generated from a dirty working tree at revision `d75b9e8`; their
script provenance differs from the later committed script. Their results
are retained as historical measurements, not as provenance-equivalent
evidence for the current committed script.

The fresh 2 December aligned and unaligned runs were generated at source
revision `efe7c2b94d98706e33535cc74d078e46664d648b`. Both evidence records
report no modified tracked files and record the same benchmark script
SHA-256:

`f9872546c3fd6baf11512f91ded980d48cec4fc53c8b58d76e11ef2442a687ca`

The evidence files are:
- `evidence/results/native-eventtime/efe7c2b-james-rev5-unaligned-final-20261202T160152Z.json`
- `evidence/results/native-eventtime/efe7c2b-james-rev5-aligned-final-20261202T161007Z.json`

Both were committed in `ef43f68`. This satisfies the source/script
provenance record for these two new batches; it does not upgrade the
provenance of the older 30 November runs.

### Recorded script hashes in the 30 November files

The three 30 November native benchmark files each record a SHA-256 prefix
of the benchmark script as it was in the working tree. The aligned file and
the screenshot file record `d964568dd552`, which equals the script committed
at `8091467`. The unaligned file records `46f00949316b`, which equals the
script committed at `c00699d`. The two committed versions differ only by the
optional `--align-to-second` flag, which has no effect when it is not passed.
The files remain labelled dirty, and this paragraph does not change their
provenance status.

### Slowdown of the 2 December native benchmark batches

The 2 December clean batches are slower than the 30 November batches. For
the unaligned batch the median event-to-verified time rose from 0.994 s to
3.407 s, and 0/10 runs were under one second (5/10 and 6/10 on 30 November).
The aligned batch reached 6/10 under one second with a median of 0.9825 s
(10/10 and 0.439 s on 30 November). The target of at least 9/10 under one
second is not met in either clean batch.

| Median (s), unaligned | 30 Nov (dirty) | 2 Dec (efe7c2b) |
|---|---:|---:|
| event_to_verified_s | 0.994 | 3.407 |
| event_to_logged_s | 0.916 | 2.997 |
| responder_execution_s | 0.242 | 1.168 |
| authorization_denial_seconds | 5.08 | 5.208 |

The following were checked and do not explain the difference. The watcher
poll interval is 0.05 s in both batches. The LocalStack version (2026.11.0,
pro edition) and the persistence setting are the same. Between `d75b9e8` and
`efe7c2b`, the files under scripts, soar, detector and config that run in
this benchmark changed only in `scripts/auto_soar_watcher.py` (25 lines) and
`soar/cloud_soar_responder.py` (13 lines). Both changes are fail-closed
validation checks and add no wait, retry or API call. On 3 December no
competing consumer or watcher was running and the host was idle (load average
0.06). The end-of-batch load readings (0.31 on 30 November, 1.15 on
2 December) are single samples and are not offered as a cause.

One observation was not tested. The LocalStack instance holds about 7,000
undelivered messages across the main security queue and four older test
queues, and the main EventBridge rule delivers to all five. Whether this
affects the benchmark was not tested. **The cause of the slowdown is not
determined, and no controlled rerun was performed.**

### Attempts ledger for Scenario 1 autonomous runs

This table lists every attempt whose result files are committed in the
repository.

| Group | Commit | Runs | Counted | Reason |
|---|---|---:|---|---|
| Accepted | e2a9e6f | 2 | Yes | clean tree, all controls verified |
| Accepted | 0329777 | 8 | Yes | clean tree, code identical to e2a9e6f |
| Excluded | 523a86c | 10 | No | watcher read a stale shared checkpoint offset, no action taken (commit 64df472) |
| Excluded | ef84029 | 4 | No | diagnostic runs, region mismatch and stale queue events (commit 82a4d28) |
| Excluded | ef84029 | 1 | No | diagnostic run on a modified working tree (commit 82a4d28) |

Accepted records are in `evidence/results/autonomous/`. Excluded records are
in `evidence/results/autonomous-diagnostic/`.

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
