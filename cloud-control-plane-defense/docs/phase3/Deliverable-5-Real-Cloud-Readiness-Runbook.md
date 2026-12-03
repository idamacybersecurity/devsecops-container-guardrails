# Phase 3 — Deliverable 5: Real-Cloud Readiness Without Cost

## 1. Objective and execution boundary

This runbook defines how the Cloud Control-Plane Defense pipeline could be
validated against AWS, distinguishes checks that are already testable locally
from checks that require AWS, and records the assumptions that remain
unverified.

The project was developed and tested against LocalStack. Its current results
must not be represented as proof of production AWS behavior.

**Cost and account boundary**

- No AWS account is to be created for this deliverable.
- No paid AWS account or paid service is to be used.
- No AWS resources are to be provisioned as part of this deliverable.
- No live attack, IAM mutation, CloudTrail stop operation, or credential
  revocation test is authorized by this runbook.
- A future real-AWS validation may proceed only if an already-authorized
  account is available and every proposed operation is independently
  confirmed to remain within the user's zero-cost boundary.
- Free-tier eligibility, promotional credits, or an estimated low cost are
  not proof that an operation will cost $0.
- If the exact cost cannot be established before an operation, do not run it.

**Execution status:** This is a readiness procedure and validation plan.
No real-AWS validation was performed for D5.

## 2. Actual project architecture

The Terraform configuration defines the following relevant components:

1. A multi-Region CloudTrail trail with log-file validation.
2. An S3 audit bucket and a customer-managed KMS key for audit delivery.
3. An EventBridge rule matching selected CloudTrail management events.
4. An SQS security-event queue and dead-letter queue.
5. A Python SQS consumer and control-plane detector.
6. A watcher that processes alerts and invokes the SOAR responder.
7. IAM developer, CI/CD, and production roles, including a role-assumption
   chain.
8. A Secrets Manager application-configuration secret encrypted with KMS.

The intended event path is:

CloudTrail -> EventBridge -> SQS -> detector -> watcher -> SOAR responder

The separate StopLogging state detector polls CloudTrail trail status. Its
current caller-attribution function returns no attributed principal, so it
does not independently establish who disabled logging.

## 3. Checks that remain local

The following checks can and should remain in the local automated test
environment. They do not require a real AWS account.

| Check | Local validation method | Evidence |
|---|---|---|
| Adversary emulation | Replay CloudTrail-shaped fixtures for the documented techniques | D1 matrix, fixtures, tests |
| Expected detections and responses | Run fixture-driven detector and responder tests | D1 tests and results |
| Detection precision, recall and false-positive rate | Re-run the fixed-seed detection-quality evaluation | D2 results JSON |
| Detection processing latency | Re-run the local fixture-processing benchmark | D2 results JSON |
| Protected-principal handling | Run responder safety tests for protected and break-glass principals | D3 tests |
| Dry-run behavior | Verify that dry-run makes no IAM mutations | D3 tests |
| Idempotence | Repeat the same response and verify no duplicate mutation | D3 tests |
| Rollback | Apply a controlled local test mutation and verify restoration | D3 tests |
| Exact event replay | Replay the same event ID and fingerprint | D4 detector and SQS tests |
| Conflicting event IDs | Reuse an event ID with a different payload | D4 collision tests |
| Duplicate and reordered events | Replay, reorder, and duplicate fixtures | D4 regression tests |
| Forged or modified records | Modify signed records, checkpoints, or anchors | D4 integrity tests |
| Truncation and crash handling | Remove log records or simulate append/anchor failure | D4 watcher tests |
| Terraform and policy checks | Run Terraform validation and the existing OPA/Conftest checks | Existing policy evidence |

These tests establish behavior within the local test environment. They do
not establish AWS service delivery guarantees, AWS IAM enforcement behavior,
or production operational readiness.

## 4. Checks that require a real AWS account

The following behaviors cannot be conclusively established by LocalStack
tests alone.

### 4.1 Native CloudTrail management-event delivery

**Why AWS is required**

The project has already documented that LocalStack did not emit the expected
native CloudTrail event for the tested trust-policy mutation. The downstream
path was tested using a deliberately published synthetic event instead.

**AWS validation objective**

Verify that an actual AWS API call produces a CloudTrail management event
with the expected event source, event name, event ID, event time, account,
Region, and caller identity.

**Safe validation procedure**

1. Use only an existing, authorized AWS account.
2. Inspect the account's existing CloudTrail configuration without changing
   it.
3. Confirm whether management-event history is available.
4. Select a harmless, read-only management API operation for an initial
   delivery check.
5. Locate the resulting event using CloudTrail Event History or the existing
   approved event-delivery destination.
6. Compare the event fields with the detector's expected input format.
7. Record delivery delay, missing fields, and any transformation required.
8. Do not create another trail, enable data events, enable Insights, or add a
   second event copy as part of this zero-cost procedure.

**Status:** Not validated against real AWS.

### 4.2 StopLogging event delivery and attribution

**Why AWS is required**

The native StopLogging event path has not been verified in the local
environment. The project's independent state-polling detector can observe a
transition from logging enabled to logging disabled, but the current
implementation cannot attribute the caller and requires operator judgement.

**AWS validation objective**

Establish whether AWS records and delivers the StopLogging management event
through the expected event path, whether the detector receives it, and
whether the event contains usable caller attribution.

**Safe validation procedure**

1. First inspect the existing trail, its status, selectors, and delivery
   configuration using read-only API calls.
2. Confirm the exact existing EventBridge rule, target, SQS queue, and
   permissions.
3. Confirm that the test will not disable an organization's only audit trail.
4. Do not stop a shared, organizational, production, or otherwise required
   trail.
5. A StopLogging mutation may only be considered in a separately approved,
   disposable test environment with independent audit coverage and a
   verified restoration procedure.
6. Before any such mutation, obtain explicit authorization and confirm that
   the operation and all required resources meet the $0 cost boundary.
7. If those conditions cannot be met, do not execute the mutation. Record the
   native StopLogging delivery and attribution behavior as unverified.
8. If an authorized test is ever performed, verify that logging is restored
   and that the trail reports logging enabled before closing the test.

**Important:** The current state-polling detector does not prove native
CloudTrail event delivery and must not be described as caller attribution.

**Status:** Not validated against real AWS.

### 4.3 STS role-session revocation semantics

**Why AWS is required**

LocalStack policy readback does not prove that AWS rejects requests made with
previously issued temporary credentials after session revocation.

**AWS validation objective**

Verify that a previously issued role session is denied after the AWS
`AWSRevokeOlderSessions` policy is applied, while a newly issued session
after the revocation threshold can still operate according to the intended
policy.

**Safe validation procedure**

1. Use only an existing, authorized account and an isolated disposable test
   role approved for this purpose.
2. Do not use the break-glass role, an administrator role, a production role,
   or a shared role.
3. Confirm the exact permissions and trust policy of the test role.
4. Obtain temporary credentials for the test role and verify a harmless
   allowed read operation.
5. Record the credential issue time and the successful baseline result.
6. Apply the documented session-revocation policy only to the disposable
   test role, with explicit authorization.
7. Re-test the old credentials and verify that AWS denies the protected
   operation after policy propagation.
8. Obtain a new session after the revocation threshold and verify the
   expected allowed behavior.
9. Remove the test policy and restore the role's original state.
10. Verify restoration and retain sanitized evidence without recording
    secret keys, session tokens, or other credentials.

Do not perform this test if a disposable role and reliable rollback cannot
be guaranteed. Do not infer that a policy was effective merely because IAM
accepted or returned the policy document.

**Status:** Not validated against real AWS.

### 4.4 AWS IAM authorization and containment behavior

**Why AWS is required**

LocalStack's IAM enforcement is not a substitute for AWS authorization
evaluation, policy propagation, and temporary-credential behavior.

**AWS validation objective**

Confirm the actual AWS behavior of the containment policies and the
responder's least-privilege API permissions.

**Safe validation procedure**

1. Review the responder's proposed IAM API calls and exact resource scope.
2. Review the protected-principal and break-glass allow-list.
3. Use policy simulation or read-only policy inspection where suitable.
4. Do not attach a quarantine policy to a real administrator, break-glass,
   shared, or production principal.
5. Any future mutation test must use an isolated disposable principal,
   explicit approval, and a verified rollback path.
6. Record AWS authorization results separately from LocalStack results.

**Status:** Not validated against real AWS.

### 4.5 EventBridge-to-SQS delivery and permissions

**Why AWS is required**

LocalStack tests cannot prove that AWS service principals, queue policies,
event patterns, retries, and dead-letter handling behave identically in AWS.

**AWS validation objective**

Verify the existing EventBridge rule matches a real CloudTrail management
event and that the configured SQS target receives the event.

**Safe validation procedure**

1. Inspect the existing EventBridge rule and target.
2. Inspect the existing SQS queue policy and confirm the expected EventBridge
   source ARN restriction.
3. Inspect the dead-letter queue and redrive configuration.
4. Use an already available approved event and existing queue where possible.
5. Verify message arrival, consumer handling, and acknowledgement behavior.
6. Do not create additional queues, archives, pipes, or replay resources for
   this check without a separately verified zero-cost basis.

**Status:** Not validated against real AWS.

### 4.6 CloudTrail S3 and KMS delivery

**Why AWS is required**

The Terraform configuration uses an S3 audit bucket and a customer-managed
KMS key. LocalStack acceptance of the configuration does not prove that AWS
CloudTrail can deliver and encrypt log files using the deployed policies.

**AWS validation objective**

Verify the existing trail's S3 bucket policy, KMS key policy, delivery
status, and log-file validation behavior.

**Safe validation procedure**

1. Inspect existing trail configuration and delivery status.
2. Inspect the existing S3 bucket policy and KMS key policy.
3. Confirm that the CloudTrail service principal and source-ARN conditions
   are correct.
4. If an approved existing trail is already delivering logs, inspect its
   existing delivery evidence.
5. Do not create a new customer-managed KMS key or a new audit bucket for
   this runbook.
6. Do not enable additional paid event categories or duplicate delivery.

**Status:** Not validated against real AWS.

## 5. Zero-cost decision gates

Before any future real-AWS operation, all of the following must be true:

1. The account already exists and is authorized for the test. No account is
   to be created for this project.
2. The operation is permitted by the account owner and applicable policy.
3. The exact AWS services and API operations are identified.
4. The pricing treatment for every resource and operation is checked using
   current official AWS pricing information.
5. Existing free allowances, account eligibility, current consumption, and
   regional applicability are verified rather than assumed.
6. No paid resource, subscription, promotional-credit dependency, or
   unapproved service is required.
7. No resource will be left running or retained in a way that can generate
   charges.
8. A rollback and cleanup procedure exists for every mutation.
9. The test cannot lock out an administrator, break-glass identity, or
   unrelated workload.
10. If any condition is uncertain, stop and do not run the test.

### Cost-sensitive services in this project's Terraform

| Service or resource | Cost consideration | D5 rule |
|---|---|---|
| CloudTrail management events | One copy of ongoing management events can be delivered free, subject to AWS limits and configuration | Inspect existing configuration; do not add duplicate trails |
| CloudTrail data events and additional copies | Can incur charges | Do not enable for D5 |
| S3 audit bucket | Storage, requests, and applicable transfer costs may apply | Do not create a bucket for D5 |
| Customer-managed KMS key | AWS publishes a monthly key charge | Do not create a key for D5 |
| Secrets Manager secret | Stored secrets and API calls are chargeable | Do not create a secret for D5 |
| SQS | AWS publishes a monthly request free allowance, subject to terms and usage | Use only an existing queue after checking usage and cost |
| EventBridge | Pricing depends on the event bus and feature used | Inspect existing default-bus configuration; do not enable paid features |
| CloudWatch Logs | Ingestion, storage, and other usage can incur charges | Do not configure new log delivery for D5 |
| IAM and STS | The relevant IAM and STS API operations do not require creating a paid compute resource, but surrounding services and workloads may cost money | Restrict any future test to approved disposable identities |

A free allowance is not a project-wide cost guarantee. The zero-cost boundary
takes precedence over completing a live validation.

## 6. Current implementation blockers before a real deployment

The current code is configured for LocalStack in several places:

- `config/soar.json` specifies
  `http://127.0.0.1:4566` and the LocalStack account ID
  `000000000000`.
- `detector/sqs_consumer.py` defines a LocalStack endpoint directly.
- The watcher and responder construct AWS clients using the configured
  endpoint.
- Multiple autonomous test scripts explicitly use the LocalStack endpoint
  and test credentials.

Therefore, the current implementation must not be pointed at an AWS account
by changing only one endpoint or account ID.

Before any separately approved AWS deployment, a distinct deployment
configuration and review would be required to ensure:

1. No LocalStack endpoint or test credential can be used accidentally.
2. AWS account and Region identity are checked before every mutation.
3. The break-glass and protected-principal configuration is correct for the
   target account.
4. IAM permissions are least-privilege and resource-scoped.
5. Read-only validation is separated from containment mutation.
6. Rollback behavior is tested against the intended AWS resource types.
7. Credentials are supplied through an approved AWS credential mechanism,
   not embedded in source or test configuration.

These are readiness requirements, not changes performed by D5.

## 7. Assumptions and unverified behavior

The following items remain assumptions until validated in an authorized
real-AWS environment:

- Native CloudTrail StopLogging event delivery to the expected EventBridge
  rule and SQS target.
- Reliable caller attribution for StopLogging events.
- AWS STS rejection of previously issued role credentials after applying
  the session-revocation policy.
- AWS policy propagation timing and the effect on existing sessions.
- EventBridge matching and SQS delivery for the actual AWS event envelope.
- CloudTrail S3 delivery and KMS encryption under the deployed policies.
- AWS IAM authorization behavior for the responder's containment actions.
- Operational recovery and rollback under real AWS API failures.

No live-AWS result is claimed for these assumptions.

## 8. Evidence and validation record

D5 evidence consists of this runbook and the existing local evidence
referenced by the Phase 3 D1-D4 deliverables.

| Evidence | Status |
|---|---|
| D1 adversary matrix and replayable fixtures | Completed locally |
| D2 fixed-seed detection metrics | Completed locally |
| D3 responder safety tests | Completed locally |
| D4 replay and tamper resistance tests | Completed locally |
| D5 real-cloud readiness runbook | Authored; real AWS checks not executed |
| Real AWS StopLogging delivery | Not validated |
| Real AWS STS session revocation | Not validated |
| Real AWS EventBridge/SQS delivery | Not validated |
| Real AWS CloudTrail S3/KMS delivery | Not validated |

## 9. Conclusion

The project has a defined path for validating AWS-specific behavior, but
those checks have not been performed against a real AWS account.

The local test suite provides evidence for detector, responder, replay,
ledger, and integrity behavior in the local environment. Native CloudTrail
delivery, AWS IAM enforcement, STS session revocation, and AWS service
integration remain unverified.

This runbook does not authorize account creation, resource provisioning,
paid services, or live mutation testing. Any real-cloud validation must first
satisfy the zero-cost decision gates. Where those gates cannot be satisfied,
the behavior remains explicitly documented as an assumption.
