# Phase 3 — Deliverable 1: Adversary Emulation Matrix

## 1. Purpose

This deliverable records a reproducible adversary-emulation matrix for the cloud control-plane defense project. It maps selected MITRE ATT&CK cloud techniques to CloudTrail-shaped test events, observed detector behavior, and automated-responder eligibility.

The matrix documents both detections and known coverage gaps. A technique appearing in the matrix does not mean the detector fully implements or detects that technique.

## 2. Test environment and method

- Environment: LocalStack; no paid AWS services used.
- Event format: EventBridge envelopes containing CloudTrail-shaped event details.
- Detector under test: `detector/cloud_control_plane_detector.py`.
- Responder eligibility check: `scripts/auto_soar_watcher.py`.
- Machine-readable scenarios: `evidence/phase3/deliverable-1/fixtures/adversary-matrix-fixtures.json`.
- Automated tests: `tests/test_phase3_adversary_matrix.py`.

The fixture replay tests load the JSON scenarios, feed their events through the detector, and compare observed detection counts and watcher eligibility with each fixture's expected results.

## 3. Adversary emulation matrix

| ATT&CK ID | Technique | Emulated activity | Observed result | Coverage assessment |
|---|---|---|---|---|
| T1098.003 | Additional Cloud Roles | Attach `AdministratorAccess` to a role | HIGH `iam_privilege_escalation`; watcher eligible | Detected |
| T1548.005 | Temporary Elevated Cloud Access | Three successful AssumeRole events forming a Developer → CI/CD → Production chain | INFO role-assumption telemetry and HIGH `privileged_role_chain`; watcher eligible | Partial, project-specific role-name heuristic |
| T1078.004 | Cloud Accounts | Successful ordinary AssumeRole | INFO `role_assumption`; not watcher eligible | Telemetry only; not treated as compromise by itself |
| T1685.002 | Disable or Modify Cloud Logs | CloudTrail StopLogging event | CRITICAL `defense_evasion`; watcher eligible | Detected |
| T1686.001 | Cloud Firewall | AuthorizeSecurityGroupIngress event | No alert | Not detected |
| T1578.003 | Delete Cloud Instance | TerminateInstances event | No alert | Not detected |
| T1136.003 | Cloud Account | IAM CreateUser event | No alert | Not detected |
| T1098.004 | SSH Authorized Keys | SendSSHPublicKey event | No alert | Proxy event only; not proof of persistent authorized_keys modification |
| T1555.006 | Cloud Secrets Management Stores | Three distinct GetSecretValue events within 30 seconds | HIGH `secret_enumeration_burst`; watcher eligible | Detected; enumeration is not proof of exfiltration |
| T1110.003 | Password Spraying | Three failed ConsoleLogin events against different users | No alert | Weak indicator probe; does not prove the same password was tried |
| T1552.001 | Credentials In Files | S3 GetObject request for an object named `.env` | No alert | Weak indicator probe; object name does not prove credentials were present |
| T1098.001 | Additional Cloud Credentials | CreateAccessKey for another user | HIGH `iam_privilege_escalation`; watcher eligible | Detected |

## 4. Detection and response interpretation

The matrix distinguishes three separate outcomes:

1. **Detection:** The detector emitted an alert matching the fixture's expected detection type.
2. **Telemetry only:** The event was recorded but did not meet the detector's criteria for an actionable security alert.
3. **No detection:** The tested event sequence did not produce an alert.

Watcher eligibility is a separate decision from detection. The watcher requires HIGH or CRITICAL severity, a supported detection type, sufficiently clear attribution, and a non-root quarantine principal. Eligibility does not prove that a quarantine action was executed.

The four scenarios classified as detected and watcher-eligible are T1098.003, T1685.002, T1555.006, and T1098.001. The T1548.005 chain is also watcher-eligible under the current project-specific heuristic, but it is classified as partial coverage rather than full technique coverage.

## 5. Important coverage limitations

### T1548.005 — Temporary Elevated Cloud Access

The current test uses a sequence of AssumeRole events and configured role-name suffixes to identify a privileged path. This is a project-specific heuristic. It does not establish comprehensive detection of temporary privilege escalation, and it does not cover every possible cloud privilege-escalation path.

### T1098.004 — SSH Authorized Keys

The fixture uses SendSSHPublicKey as a proxy event. This is not equivalent to proving that a persistent SSH authorized_keys file was modified. The test is therefore recorded as a proxy-event coverage gap.

### T1110.003 — Password Spraying

The fixture contains failed login attempts against multiple users. It does not establish that the same password was used against those accounts. The test is a weak failed-login-pattern probe, not proof of password spraying.

### T1552.001 — Credentials In Files

The fixture uses an S3 object key named `.env`. The object name alone does not prove that the object contains credentials or that credentials were successfully retrieved or misused.

### Other undetected scenarios

The tested security-group ingress, instance termination, IAM user creation, SSH key push, failed-login, and S3 object retrieval scenarios did not produce alerts as recorded above. These are explicit gaps in the tested detector behavior, not claims that the underlying cloud activity is inherently benign.

## 6. Fixture inventory and reproducibility

The machine-readable fixture file contains:

- 12 unique technique scenarios.
- 18 CloudTrail-shaped event records.
- Multi-event sequences for role assumption, secret enumeration, and failed login probes.
- Expected detection counts, watcher eligibility, and coverage classifications.

The fixture replay tests verify the detector's observed output against the expected results. This makes the scenarios repeatable and allows future detector changes to be checked for regressions.

## 7. Test validation

The adversary-matrix tests are run alongside the existing detector, responder, and watcher regression tests:

    ~/ccpd-venv/bin/python -m pytest -q \
      tests/test_phase3_adversary_matrix.py \
      tests/test_cloud_control_plane_defense.py \
      tests/test_cloud_soar_responder.py \
      tests/test_watcher_retry_and_stoplogging.py

At the latest recorded validation point, the combined suite reported **191 passed**. A fresh final run and its machine-readable result must be retained as evidence before this deliverable is signed off.

## 8. Scope and claims

This deliverable demonstrates repeatable testing of selected CloudTrail-shaped adversary scenarios against the current LocalStack-based detector and watcher logic.

It does not establish complete MITRE ATT&CK coverage, production AWS validation, or a measured precision/recall/false-positive rate. Those require broader attack and benign datasets and belong to subsequent Phase 3 work.
