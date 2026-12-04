# Phase 3 — Deliverable 2: Detection Quality Metrics

## 1. Objective

Evaluate the detector against the confirmed-positive scenarios from the Phase 3 adversary emulation matrix and a seeded synthetic benign workload.

This evaluation measures fixture-level detection quality and local detector processing latency. It does not establish production detection accuracy or end-to-end incident response performance.

## 2. Evaluation configuration

| Parameter | Value |
|---|---:|
| Random seed | `20261203` |
| Confirmed-positive attack sequences | 4 |
| Synthetic benign sequences | 1,000 |
| Events per benign sequence | 5 |
| Total benign events | 5,000 |
| Distinct API operations | 15 |
| Detector instances | Independent instance per sequence |
| Security alert threshold | HIGH or CRITICAL |

The benign workload is generated deterministically using the fixed seed. Each sequence contains five operations sampled without replacement from a curated pool of 15 API operations. Request parameter values are randomized.

Sequence diversity is defined by the ordered API operation names and event sources. Request parameter values are excluded from the signature. The resulting workload contains 999 unique signatures and one duplicate.

The workload includes 314 `GetSecretValue` events, with no more than one such event in any individual sequence. These are synthetic workload inputs, not observations from production users or systems.

## 3. Ground truth and scoring methodology

Only adversary-matrix scenarios labelled `detected` and having a non-empty `expected_alert_counts` map are included as confirmed-positive cases.

The evaluation unit is an independent event sequence.

- **True positive (TP):** A positive sequence produces exactly the expected HIGH/CRITICAL alert types and counts.
- **False negative (FN):** A positive sequence does not produce exactly the expected HIGH/CRITICAL alert types and counts.
- **False positive (FP):** A benign sequence produces at least one HIGH/CRITICAL alert.
- **True negative (TN):** A benign sequence produces no HIGH/CRITICAL alert.

INFO alerts are excluded from security detection scoring.

The evaluator uses exact alert-count matching. An additional unexpected security alert or an incorrect alert multiplicity causes the positive sequence not to match its expected result.

Metrics:

- Precision = TP / (TP + FP)
- Recall = TP / (TP + FN)
- False-positive rate = FP / (FP + TN)

A metric is recorded as `null` when its denominator is zero.

## 4. Aggregate results

| Metric | Result |
|---|---:|
| True positives | 7 |
| False positives | 0 |
| False negatives | 1 |
| True negatives | 1,000 |
| Precision | 1.000 (100%) |
| Recall | 0.875 (87.5%) |
| False-positive rate | 0.000 (0%) |

Seven of the eight selected positive sequences produced exactly their expected security alert counts. The exception is T1136.003 (IAM user creation): the detector emits a MEDIUM `iam_account_creation` alert, but the metric counts only HIGH and CRITICAL alerts, so it is scored as a false negative. The metric definition was not changed to improve the figure. None of the 1,000 generated benign sequences produced a HIGH/CRITICAL alert.

These figures describe only this constructed evaluation set. In particular, the recall denominator contains eight selected positive fixtures; it does not represent all techniques in the adversary matrix or the full range of cloud attacks.

## 5. Per-technique results

| ATT&CK technique | Scenario | Expected alert | Observed alert | Result |
|---|---|---|---|---|
| T1098.003 | Additional Cloud Roles | `iam_privilege_escalation`: 1 | `iam_privilege_escalation`: 1 | Detected |
| T1685.002 | Disable or Modify Cloud Log | `defense_evasion`: 1 | `defense_evasion`: 1 | Detected |
| T1555.006 | Cloud Secrets Management Stores | `secret_enumeration_burst`: 1 | `secret_enumeration_burst`: 1 | Detected |
| T1098.001 | Additional Cloud Credentials | `iam_privilege_escalation`: 1 | `iam_privilege_escalation`: 1 | Detected |
| T1686.001 | Cloud Firewall | `cloud_firewall_public_ingress`: 1 | `cloud_firewall_public_ingress`: 1 | Detected |
| T1578.003 | Delete Cloud Instance | `cloud_instance_termination`: 1 | `cloud_instance_termination`: 1 | Detected |
| T1110.003 | Password Spraying | `password_spraying`: 1 | `password_spraying`: 1 | Detected |
| T1136.003 | Cloud Account | `iam_account_creation`: 1 | None counted (MEDIUM alert emitted; metric counts HIGH/CRITICAL only) | Missed under metric definition |

No benign sequence produced any of the corresponding detection types in this run.

## 6. Scenarios excluded from primary scoring

The following four matrix scenarios are not included in the primary TP/FN calculation:

| Technique | Scenario | Matrix coverage | Reason for exclusion |
|---|---|---|---|
| T1548.005 | Temporary Elevated Cloud Access | Partial project-specific heuristic (matrix label); a privileged AssumeRole-chain heuristic was added afterwards | Relies on role-name conventions and does not evaluate effective IAM permissions, so it is not scored as a confirmed positive |
| T1078.004 | Cloud Accounts | Telemetry only (matrix label); expected-caller check added afterwards | Detection works only where expected-caller relationships are configured; otherwise the result is INFO telemetry, so it is not scored as a confirmed positive |
| T1098.004 | SSH Authorized Keys | Detected proxy event (SendSSHPublicKey); containment-ineligible | Proxy event does not establish persistent authorized-key modification |
| T1552.001 | Credentials In Files | Credential-file access detected; containment-ineligible | An S3 object access with a credential-like name does not establish that the object contains credentials |

Excluding these scenarios avoids treating unsupported or insufficiently grounded indicators as confirmed malicious ground truth. Their exclusion must not be interpreted as successful detection or as evidence that the detector covers those techniques.

## 7. Local processing latency

| Measurement | Samples | Median (ms) | P95 (ms) |
|---|---:|---:|---:|
| Local time to first security alert in positive sequences | 7 | 0.165582 | 4.287174 |
| Benign event detector processing | 5,000 | 0.0300055 | 0.068684 |

The positive-sequence metric measures monotonic elapsed time from first event submission in a sequence until its first HIGH/CRITICAL alert, as defined by the evaluator.

The positive latency sample count is only seven (the missed sequence has no HIGH/CRITICAL alert). Consequently, its P95 is effectively the slowest observed sample and should not be treated as a stable tail-latency estimate.

These measurements cover local detector processing only. They exclude CloudTrail event delivery, EventBridge, SQS transport, watcher polling, SOAR execution, credential revocation, and verification of remediation. They are not end-to-end time-to-detect or time-to-respond measurements.

## 8. Reproducibility

The evaluator uses the fixed seed `20261203`.

Two evaluator runs were compared after removing the variable latency fields. The seeded workload, aggregate metrics, per-technique outcomes, and excluded-scenario results were identical.

Latency values are expected to vary between runs because they measure runtime performance.

The result JSON records the SHA-256 digest of the adversary-matrix fixture file used during evaluation.

## 9. Limitations and interpretation

1. The primary positive set contains only eight scenarios. The reported 87.5% recall is conditional on this small fixture set.
2. The 1,000 benign sequences are generated synthetic inputs, not representative production telemetry.
3. The benign signature definition excludes request parameter values. Therefore, 999 unique signatures does not mean 999 unique real-world behavioral patterns.
4. The benign workload samples from a curated operation pool. It does not model the full range of legitimate cloud workloads or attacker behavior.
5. Zero false positives in this workload does not establish a zero production false-positive rate.
6. Local detector timings do not measure event ingestion, delivery, response, or remediation latency.
7. The excluded scenarios remain coverage gaps or partial indicators and require separate detection engineering and validation.

The results should be presented as a repeatable fixture-based evaluation, not a production efficacy claim.

## 10. Evidence artifacts

| Artifact | Purpose |
|---|---|
| `scripts/phase3_detection_quality.py` | Seeded detection-quality evaluator |
| `tests/test_phase3_detection_quality.py` | Dedicated evaluator tests |
| `evidence/phase3/deliverable-1/fixtures/adversary-matrix-fixtures.json` | Attack scenario fixtures and expected results |
| `evidence/phase3/deliverable-2/detection-quality-results.json` | Machine-readable evaluation results |
| `evidence/phase3/deliverable-2/pytest-results.xml` | Combined regression JUnit report |
| `evidence/phase3/deliverable-2/pytest-run.log` | Combined regression output |

The JSON result is the authoritative source for exact measurements. This report summarizes its results and methodology.
