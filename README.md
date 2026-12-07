# Enterprise DevSecOps Pipeline & Container Supply Chain Security Engine

An end-to-end security engineering project demonstrating how to protect applications, container images, Kubernetes workloads, cloud control planes, runtime environments, and AI agents across the software delivery lifecycle.

The project brings together **DevSecOps automation, software supply-chain security, Kubernetes admission control, zero-trust workload identity, service-mesh security, eBPF runtime detection, automated containment, security resilience testing, and AI-agent runtime protection**.

It is developed and validated through practical security implementations, controlled adversarial testing, automated regression tests, and preserved technical evidence.

**Repository:** [github.com/idamacybersecurity/devsecops-container-guardrails](https://github.com/idamacybersecurity/devsecops-container-guardrails)

---

## Table of Contents

- [Project Overview](#project-overview)
- [Security Architecture](#security-architecture)
- [Core Security Capabilities](#core-security-capabilities)
  - [1. Secure DevSecOps Pipeline](#1-secure-devsecops-pipeline)
  - [2. Container Supply-Chain Security](#2-container-supply-chain-security)
  - [3. Kubernetes Admission Control](#3-kubernetes-admission-control)
  - [4. Supply-Chain Verification Performance](#4-supply-chain-verification-performance)
  - [5. OCI Artifact Mirroring](#5-oci-artifact-mirroring)
  - [6. SPIFFE/SPIRE Workload Identity](#6-spiffespire-workload-identity)
  - [7. Zero-Trust Service Mesh](#7-zero-trust-service-mesh)
  - [8. Runtime Threat Detection and Observability](#8-runtime-threat-detection-and-observability)
  - [9. Automated Security Chaos Engineering](#9-automated-security-chaos-engineering)
  - [10. AI Agent Runtime Security](#10-ai-agent-runtime-security)
  - [11. Correlated AI Defense and Kernel Enforcement](#11-correlated-ai-defense-and-kernel-enforcement)
  - [12. Cloud Control-Plane Defense](#12-cloud-control-plane-defense)
- [Security Testing and Validation](#security-testing-and-validation)
- [Technology Stack](#technology-stack)
- [Execution Environments](#execution-environments)
- [Repository Structure](#repository-structure)
- [Security Design Principles](#security-design-principles)
- [Project Scope](#project-scope)

---

## Project Overview

Traditional DevSecOps pipelines often concentrate on source-code scanning and container image vulnerabilities. This project extends that approach by implementing security controls across several connected layers:

1. **Source and build security** — identify insecure code, exposed secrets, and policy violations before deployment.
2. **Software supply-chain security** — generate SBOMs, scan dependencies, sign container images, and attach verifiable build and SBOM attestations.
3. **Kubernetes security** — verify trusted images and enforce admission policies before workloads are allowed to run.
4. **Workload identity and communication security** — use SPIFFE/SPIRE identities, mutual TLS, and service-mesh authorization.
5. **Runtime security** — use eBPF-based monitoring to detect suspicious workload activity and support automated response.
6. **Cloud security** — monitor cloud control-plane activity, detect identity and configuration threats, and execute controlled containment.
7. **AI-agent security** — restrict agent tool access, detect runtime behavior, prevent sensitive output leakage, and quarantine eligible containers.
8. **Resilience engineering** — deliberately introduce controlled failures to test security enforcement, recovery, and observability.

The objective is to demonstrate how multiple independent security controls can work together rather than relying on a single scanner, policy, or security product.

## Security Architecture

The project follows a layered defense-in-depth model.

```text
                 SOURCE CODE AND DEVELOPER WORKFLOW
                               |
                     Pre-commit Security
                    OPA / Conftest / Secrets
                               |
                       CI/CD PIPELINE
                               |
               SAST / Secret Scanning / SBOM
                     Vulnerability Scanning
                               |
                   IMAGE SIGNING AND ATTESTATION
                    Cosign / SLSA / CycloneDX
                               |
                    REGISTRY AND ARTIFACTS
                      Amazon ECR / Zot
                               |
                    KUBERNETES ADMISSION
                    Kyverno / Gatekeeper
                               |
                  WORKLOAD IDENTITY AND MESH
                     SPIFFE / SPIRE / Istio
                               |
                    CONTAINER RUNTIME
                               |
                 TETRAGON / eBPF OBSERVABILITY
                               |
                  DETECTION AND RESPONSE
                    SOAR / Slack / Quarantine
                               |
                  RESILIENCE AND VALIDATION
                   Chaos Engineering / Auditor

       ADDITIONAL SECURITY DOMAINS
       - Cloud Control-Plane Defense
       - AI Agent Runtime Security
       - Kernel-Level Execution Enforcement
       - LLM Egress and Output DLP
```

The architecture represents the project's security domains. Not every component runs as one continuously integrated production deployment; individual capabilities have been implemented and validated in their respective environments.

---

## Core Security Capabilities

### 1. Secure DevSecOps Pipeline

The initial application security pipeline protects a containerized Python application containing API and worker services.

Security controls include:

- Pre-commit policy validation using Conftest and OPA.
- Kubernetes and Dockerfile policy checks.
- TruffleHog scanning of staged content.
- Bandit static application security testing.
- Full Git-history secret scanning through TruffleHog.
- Automated CI execution using GitHub Actions.
- CycloneDX SBOM generation with Syft.
- Dependency and container vulnerability scanning with Grype.

The pipeline is designed to identify security issues before vulnerable or non-compliant artifacts progress through the delivery process.

### 2. Container Supply-Chain Security

The supply-chain implementation establishes a chain of trust between source code, image builds, and deployment artifacts.

Implemented capabilities include:

- Building API and worker container images through GitHub Actions.
- Generating CycloneDX software bills of materials using Syft.
- Scanning container images with Grype.
- Signing images with Cosign keyless signing.
- Using GitHub Actions OIDC identity for signing.
- Generating SLSA build provenance.
- Attaching SBOM attestations to immutable image digests.
- Verifying signatures and attestations against the expected signing identity and OIDC issuer.

A documented successful GitHub Actions workflow run (#45, commit `8d5b217`) completed image building, SBOM generation, vulnerability scanning, signing, signature verification, SBOM attestation, and attestation verification.

### 3. Kubernetes Admission Control

Kyverno is used to enforce image trust before workloads are admitted into the Kubernetes environment.

The admission security design includes:

- `ImageValidatingPolicy` resources.
- Cosign signature verification.
- SBOM attestation verification.
- Expected GitHub Actions signing identity and OIDC issuer.
- Digest-based image references.
- Fail-closed admission configuration.
- Denial of unsigned or invalid image references.

The project also uses OPA Gatekeeper to enforce Kubernetes workload security requirements, including:

- Required Istio sidecar injection.
- Non-root execution requirements.
- Privileged-container restrictions.
- Linux capability restrictions.
- Privilege-escalation controls.

Positive and negative admission tests were conducted in a local k3s environment.

### 4. Supply-Chain Verification Performance

The project investigated the performance cost of cryptographic image verification during Kubernetes admission.

Engineering work included:

- Kyverno image-verification cache configuration.
- Cache capacity and TTL configuration.
- Admission webhook timeout investigation.
- Direct Cosign attestation verification timing.
- Investigation of remote registry verification and admission latency.
- Fail-closed policy preservation during testing.

The effective Kubernetes admission webhook timeout was confirmed at 30 seconds. Direct Cosign SBOM-attestation verification completed in 21.14 seconds in one documented test.

Cache-hit behavior and the sub-500 ms admission target were not demonstrated in the performance investigation. The project therefore treats this as an optimization area rather than a completed performance achievement.

### 5. OCI Artifact Mirroring

The project investigated an alternative image-verification path using an in-cluster OCI registry.

The implementation includes:

- Zot as an internal OCI registry.
- Mirroring of image signature and attestation artifacts.
- A static public-key verification policy.
- A separate production-oriented keyless verification policy.
- Fail-closed admission enforcement.

A static-key test policy reached `READY` in the captured evidence. This approach was investigated to reduce dependence on remote verification services during admission.

It is documented separately from the remote keyless verification path; the two should not be treated as identical configurations.

### 6. SPIFFE/SPIRE Workload Identity

The project implements workload identity using SPIFFE and SPIRE.

The environment includes:

- SPIRE Server.
- SPIRE Agent.
- SPIFFE CSI Driver.
- OIDC Discovery Provider.
- Kubernetes workload registration.
- X.509 SPIFFE Verifiable Identity Documents (SVIDs).
- A Python client/server mutual TLS test harness.

The configured trust domain is:

`spiffe://devsecops.local`

Example workload identities:

```text
spiffe://devsecops.local/ns/devsecops-test/sa/mtls-client

spiffe://devsecops.local/ns/devsecops-test/sa/mtls-server
```

The captured registration evidence includes workload namespace and service-account selectors, with a documented X.509 SVID TTL of 3,600 seconds.

The supplied evidence does not establish enforcement of container image-digest selectors, so that capability is not claimed.

### 7. Zero-Trust Service Mesh

Istio and Envoy extend the project's zero-trust model into workload-to-workload communication.

Implemented controls include:

- Istio sidecar injection.
- STRICT mutual TLS using `PeerAuthentication`.
- Envoy Layer 7 access telemetry.
- Identity-based authorization.
- HTTP request and response visibility.
- OPA Gatekeeper admission guardrails.

Validation included:

- Authorized client requests successfully returning HTTP 200.
- Unauthorized requests receiving HTTP 403.
- Envoy RBAC denial logs.
- Plaintext communication failing under STRICT mTLS testing.
- Gatekeeper rejecting workloads that violated configured security requirements.
- A compliant test Pod being admitted and reaching readiness.

The tests were conducted in dedicated Kubernetes namespaces on a local k3s cluster.

### 8. Runtime Threat Detection and Observability

Cilium Tetragon provides kernel-level runtime visibility using eBPF-based tracing policies.

Custom policies were implemented to detect:

- Suspicious shell and process execution.
- Namespace-escape behavior.
- Executable activity from temporary directories.
- Write-capable access to sensitive files.
- Sensitive workspace file operations.

The telemetry architecture includes:

```text
Kubernetes Workloads
        |
        v
Cilium Tetragon
        |
        v
eBPF Tracing Policies
        |
        v
JSON Runtime Events
        |
        v
Grafana Alloy
        |
        v
Grafana Loki
        |
        v
LogQL Investigation
```

During controlled testing, Loki returned:

- Four namespace-escape detections.
- Six sensitive-file event records.

A Python ChatOps bridge consumes Tetragon events through the `tetra` CLI and delivers structured Slack notifications for selected event classes.

The system was deployed as a systemd service, and live Slack delivery was confirmed for shell-execution, namespace-escape, and sensitive-file-write alert classes.

### 9. Automated Security Chaos Engineering

The project includes a guarded Python-based chaos-engineering framework for testing security control resilience.

The framework provides three automated fault-injection playbooks:

**Kyverno admission interruption**
- Interrupts the admission-service path.
- Tests workload admission during the outage.
- Restores the service configuration.
- Verifies endpoint and admission recovery.

**Telemetry pipeline outage**
- Simulates a controlled Loki outage.
- Checks the state of persistent storage, Alloy, and Tetragon.
- Verifies Loki recovery and post-recovery telemetry.

**Tetragon agent termination**
- Terminates a Tetragon agent Pod.
- Measures DaemonSet replacement and readiness recovery.

Safety mechanisms include:

- Dry-run-by-default execution.
- Explicit `--execute` authorization.
- Namespace and target restrictions.
- Protected namespace controls.
- Restoration and rollback checks.
- Machine-readable JSON experiment records.
- A read-only resilience auditor.

Documented validation includes:

- Four successful final Kyverno acceptance runs, each rejecting five out of five requests during the tested admission outage.
- Loki recovery after a controlled 15-second outage.
- Tetragon agent recovery in 24.354 seconds.
- Controlled Tetragon-to-Slack event delivery.

The final fail-closed acceptance scorecard applies to the four designated successful Kyverno records. The historical inventory also retains unsuccessful development attempts rather than classifying them as successful.

### 10. AI Agent Runtime Security

The project extends container security into AI agent execution environments.

A local AI agent was built using:

- Ollama.
- The `llama3.2` model.
- Python-based agent and tool-execution logic.
- Docker container isolation.
- Application-level tool guardrails.
- Tetragon runtime monitoring.
- A Python SOAR response bridge.

The initial unprotected agent was tested to establish its security weaknesses, including unauthorized file access and unrestricted shell execution.

The protected implementation introduced:

- Fixture-only file access.
- Path-traversal protection.
- Symlink protection.
- Restricted shell-command allowlisting.
- Fail-closed JSONL audit logging.
- Non-root container execution.
- Read-only root filesystem.
- Dropped Linux capabilities.
- No-new-privileges.
- CPU, memory, and process limits.
- No Docker socket access.

The protected agent passed its documented 14 unit tests. Live tests confirmed that approved fixture access worked while unauthorized file access and shell operations were denied.

Tetragon captured a real kernel-level write event from a disposable container. A separate SOAR bridge successfully quarantined a designated test container, with Docker inspection confirming its exited state and exit code 137.

### 11. Correlated AI Defense and Kernel Enforcement

The later AI security work strengthened the connection between runtime events and container response.

The implementation includes:

**Event-to-container correlation**
- Consumes Tetragon runtime events.
- Validates the event policy, hook, path, permission, return value, timestamp, and container ID.
- Resolves the event's container ID prefix to exactly one Docker container.
- Checks container identity, labels, image, privilege settings, network mode, filesystem settings, and capabilities.
- Supports dry-run and explicitly authorized execution.
- Verifies the actual Docker container state after quarantine.

A ten-run live quarantine benchmark recorded:

| Measurement | Median |
|---|---:|
| Event to container termination | 0.2539 seconds |
| Event to verified container exit | 0.3651 seconds |

All ten benchmark runs recorded Docker exit code 137. These measurements were collected on a single otherwise idle host and should not be interpreted as production-load performance.

**Kernel-level execution enforcement**

Tetragon TracingPolicies were used to enforce execution restrictions through the `bprm_check_security` hook.

Controlled tests demonstrated SIGKILL enforcement against selected shell and network-tool execution attempts, including Bash, Dash, curl, wget, and netcat.

**LLM egress and output protection**

The `llm-egress-guard` proxy was implemented to:

- Restrict permitted Ollama API endpoints.
- Validate and inspect model responses.
- Detect synthetic sensitive-data patterns.
- Use regex and Shannon-entropy detection.
- Block responses when a finding is raised.
- Record proxy audit information.

A controlled response containing a synthetic secret was blocked with HTTP 403. A direct Ollama connection from the isolated agent network timed out during the proxy-bypass test.

The documented regression suites passed for the protected agent, DLP engine, DLP HTTP integration, and SOAR components.

### 12. Cloud Control-Plane Defense

The repository also contains a separate cloud security engineering component focused on AWS control-plane threats.

The implementation uses LocalStack to emulate AWS services locally, keeping the documented cloud-control-plane development and testing environment within the zero-cost boundary.

Core capabilities include:

- CloudTrail-style security event monitoring.
- EventBridge event routing.
- SQS security-event processing.
- Python-based cloud threat detection.
- IAM privilege-escalation detection.
- Defense-evasion detection.
- Secret-enumeration burst detection.
- Role-assumption and privileged-role-chain detection.
- Identity-aware alerting.
- Automated quarantine and rollback.
- Drift reconciliation.
- Terraform infrastructure policy-as-code.
- OPA/Rego validation in CI.

The SOAR responder supports dry-run by default and explicitly authorized execution. Quarantine controls include explicit deny policies, session revocation, access-key deactivation, rollback safeguards, and break-glass handling.

The drift reconciler uses detached Ed25519 signatures to verify the approved baseline before comparing Terraform-managed security resources.

The Terraform policy validation includes compliant and adversarial fixtures, with documented results of nine compliant checks and eight adversarial policy violations.

The cloud-control-plane work also includes regression coverage for identity and attribution bypass attempts.

**Phase 3 detection coverage**

Phase 3 extends the detector with eight MITRE ATT&CK for Cloud-aligned detection areas (technique IDs follow ATT&CK Enterprise v20.1):

| Detection area | Behavior covered |
|---|---|
| T1548.005 – Temporary Elevated Cloud Access | Privileged AssumeRole-chain activity identified through the project's role-path heuristic |
| T1078.004 – Cloud Account Access | Successful role assumptions checked against configured expected caller relationships, with originating-user attribution |
| T1686.001 – Cloud Firewall Modification | Detects security-group ingress, egress, and rule modifications. Unrestricted public ingress through AuthorizeSecurityGroupIngress or ModifySecurityGroupRules is HIGH; unrestricted egress and other supported modifications are MEDIUM. |
| T1578.003 – Cloud Instance Termination | Cloud instance termination activity |
| T1136.003 – IAM User Creation | Successful and attempted IAM user creation |
| T1098.004 – SSH Public-Key Delivery | EC2 Instance Connect SendSSHPublicKey attempts and outcomes, including instance and OS username attribution |
| T1110.003 – Password Spraying | Failed AWS ConsoleLogin attempts involving distinct usernames from the same source IP (IPv6 grouped by /64) and account |
| T1552.001 – Credentials in Files | Successful S3 reads of objects whose filenames match configured credential-oriented patterns (including AWS access-key exports, .pgpass, .netrc, Terraform state and variables files, and service-account keys) |

The T1548.005 classification uses a project-specific role-path heuristic; it does not evaluate effective IAM permissions or represent comprehensive privilege-escalation coverage. The T1098.004 event records temporary EC2 Instance Connect public-key delivery, not proof of persistent modification to an instance's authorized_keys file.

The regression suite completed with **412 tests passing** (383 before the second-review fixes, plus 29 tests for the credential-file and password-spray fixes). This is a test-suite result, not a claim that every detection has been validated against native AWS production traffic.

Containment eligibility is deliberately limited. The EC2 Instance Connect public-key delivery, password-spraying, and credential-file-access detections are marked ineligible for automatic containment; the watcher and SOAR responder reject these alerts for automated quarantine. The credential-file detector records a category and SHA-256 fingerprint rather than exposing the object key. A filename match indicates a potentially sensitive target, not proof that the object contained usable credentials.

Password-spraying detection correlates failed AWS ConsoleLogin events by valid source IP and account, using distinct usernames within a configurable time window. It does not establish that any attempted password was correct or that an account was compromised.

**Detection assurance and real-cloud readiness**

This work also adds measured detection quality, responder safety, replay and tamper resistance, and a zero-cost real-cloud readiness plan. The write-ups are in [`cloud-control-plane-defense/docs/phase3/`](cloud-control-plane-defense/docs/phase3/) and the evidence is in [`cloud-control-plane-defense/evidence/phase3/`](cloud-control-plane-defense/evidence/phase3/).

*Detection quality (fixed seed 20261203).* The evaluation uses eight positive attack sequences and 1,000 synthetic benign sequences (5,000 events). Only HIGH and CRITICAL alerts count as detections.

| Measure | Result |
|---|---:|
| True positives | 7 |
| False positives | 0 |
| False negatives | 1 |
| True negatives | 1,000 |
| Precision | 100% |
| Recall | 87.5% |
| False-positive rate | 0% |
| Local time to first alert (7 samples) | median ≈ 0.17 ms, p95 ≈ 4.29 ms |

The one miss is T1136.003 (IAM user creation). The detector raises a MEDIUM `iam_account_creation` alert, but the metric counts only HIGH and CRITICAL alerts, so the sequence is scored as a false negative. The metric definition was not changed to improve the figure. Four scenarios (T1548.005, T1078.004, T1098.004, T1552.001) are excluded from scoring because they are, respectively, a project-specific heuristic, a configuration-dependent check, a proxy event and a filename-based indicator. These are fixture-based measurements: they are not production performance estimates, the latencies cover local detector processing only and vary between runs, and zero false positives on synthetic traffic does not establish a zero production false-positive rate.

*Responder safety, replay and tamper resistance.*

- Protected-principal configuration prevents quarantine of root, break-glass and configured protected principals.
- The detector binds each event ID to a SHA-256 fingerprint of its payload. Exact replays are suppressed and reuse of an ID with a different payload is rejected.
- A durable SQS ledger keeps one fingerprint per event ID.
- Watcher checkpoints are authenticated with HMAC-SHA256, and the action log is hash-chained with an authenticated anchor. Modified, reordered, deleted, truncated and missing-anchor cases fail closed. The key and anchor share a host trust boundary, so a fully privileged host compromise is out of scope.

*Validation.* The final tree passes 383 tests. A fresh checkout passes 376; the seven drift-reconciler tests additionally need the git-ignored Terraform state file and pass when it is present. The signature tests (6 test functions, 7 cases) and the 7 drift tests passed with Terraform and `ssh-keygen` available. The 24-entry SHA-256 evidence manifest verifies 24 of 24.

*Real-cloud readiness.* A runbook documents what LocalStack cannot prove (native CloudTrail delivery, StopLogging attribution, STS session-revocation semantics, IAM enforcement and EventBridge-to-SQS delivery). It lists potentially chargeable AWS services that need explicit cost review before any real-cloud test. The current implementation is LocalStack-oriented, and changing only the endpoint is not sufficient. No live AWS testing has been performed, and no paid AWS account or resources were used.

To reproduce the detection-quality run:

```bash
cd cloud-control-plane-defense
python3 scripts/phase3_detection_quality.py
python -m pytest -q
```

The counts are seeded and stable. Re-running rewrites the results JSON (latencies change), which changes its checksum in the evidence manifest.

**Cost boundary:** The documented target for this environment is $0.00 in AWS service spend, using the existing host, open-source components, and the free LocalStack tier. AWS services are emulated locally; this should not be confused with a production AWS deployment.

---

## Security Testing and Validation

Testing is an important part of the project. The work uses several forms of validation rather than relying only on configuration files or successful deployment messages.

| Testing area | Validation approach |
|---|---|
| Source security | SAST, secret scanning, policy checks |
| Container security | SBOM generation and vulnerability scanning |
| Supply chain | Signature and attestation verification |
| Kubernetes | Positive and negative admission tests |
| Workload identity | SPIFFE/SPIRE registration and mTLS test harness |
| Service mesh | Authorization, mTLS, and Envoy telemetry tests |
| Runtime security | Tetragon event capture and policy enforcement |
| Automated response | Regression tests and live container quarantine |
| AI security | Adversarial tool-access and output-DLP tests |
| Cloud security | Eight ATT&CK-aligned detection areas, containment-eligibility checks, fixture-based detection metrics (7 of 8 positives, no false positives on 1,000 benign sequences), and regression tests (412 passed) |
| Resilience | Controlled outages, restoration, and recovery measurements |

Evidence is retained through test outputs, runtime logs, JSON records, container inspection, policy results, and technical reports.

---

## Technology Stack

| Category | Technologies |
|---|---|
| Programming | Python |
| CI/CD | GitHub Actions |
| Source security | Bandit, TruffleHog |
| Policy-as-code | OPA, Rego, Conftest |
| Containerization | Docker |
| SBOM | Syft, CycloneDX |
| Vulnerability scanning | Grype |
| Image signing | Cosign |
| Build provenance | SLSA |
| Container registries | Amazon ECR, Zot |
| Kubernetes | k3s |
| Admission security | Kyverno, OPA Gatekeeper |
| Workload identity | SPIFFE, SPIRE |
| Service mesh | Istio, Envoy |
| Runtime security | Cilium Tetragon, eBPF |
| Observability | Grafana Alloy, Grafana Loki, Prometheus |
| Security response | Python SOAR tooling, Slack |
| AI runtime | Ollama, llama3.2 |
| Cloud security | AWS, LocalStack, Terraform |
| Cryptographic integrity | Ed25519, SHA-256 |

---

## Execution Environments

The project has been developed and tested across several environments, depending on the security component.

- **AWS EC2 Ubuntu:** cloud-control-plane defense, runtime security, and AI-agent security workloads.
- **Local k3s on WSL2:** Kubernetes admission, SPIFFE/SPIRE, Istio, Kyverno, Zot, and Gatekeeper experiments.
- **Docker:** application containers, AI-agent isolation, and controlled runtime security testing.
- **GitHub Actions:** automated security scanning, image building, signing, and attestation workflows.
- **LocalStack:** zero-cost emulation of selected AWS cloud services for cloud-control-plane testing.

These are separate development and validation environments. The project does not claim that every component has been deployed together on a managed production Kubernetes platform.

---

## Repository Structure

The repository contains separate implementation areas for the different security domains.

| Directory or area | Purpose |
|---|---|
| `.github/workflows/` | CI/CD and automated security workflows |
| `cloud-control-plane-defense/` | AWS control-plane detection, SOAR, drift reconciliation, and Terraform policy controls |
| `ai-agent-runtime-security/` | Local AI agent, application guardrails, container isolation, and runtime security |
| `phase6-mtls-python/` | SPIFFE/SPIRE workload identity and mTLS test harness |
| `runtime-security/` | Tetragon runtime monitoring, ChatOps, and related response components |
| `chaos-engineering/` | Guarded fault-injection playbooks, experiment results, and resilience auditing |
| `policies/` | Policy-as-code rules and fixtures |
| `.github/` | Repository automation and workflow configuration |

The repository also contains supporting manifests, scripts, tests, configuration, and evidence associated with the individual implementations.

---

## Security Design Principles

The project applies the following engineering principles:

- **Defense in depth:** independent controls protect different parts of the application and infrastructure lifecycle.
- **Least privilege:** workloads and security components receive only the access required for their function.
- **Zero trust:** workload identity and communication are verified rather than implicitly trusted.
- **Fail-closed enforcement:** security verification failures should not silently permit protected workloads.
- **Immutable artifact identity:** signatures and attestations are associated with image digests.
- **Runtime visibility:** kernel-level telemetry supplements application and container logs.
- **Controlled response:** automated containment validates event and target identity before execution.
- **Safe experimentation:** destructive resilience tests require explicit authorization and bounded targets.
- **Evidence-based validation:** implementation, configuration, and demonstrated behavior are reported separately.
- **Cost awareness:** local and open-source approaches are preferred where they can meet the engineering objective.

---

## Project Scope

This repository demonstrates practical engineering across:

- DevSecOps and application security.
- Container and software supply-chain security.
- Kubernetes security and admission control.
- Zero-trust workload identity and service-mesh security.
- eBPF runtime threat detection.
- Security automation and incident containment.
- Cloud control-plane defense.
- AI-agent runtime security.
- Kernel-level execution enforcement.
- LLM egress and output data-loss prevention.
- Automated security resilience testing.

The emphasis is on building, testing, measuring, and documenting security controls—not simply deploying tools.

**Project:** Enterprise DevSecOps Pipeline & Container Supply Chain Security Engine  
**Repository:** [idamacybersecurity/devsecops-container-guardrails](https://github.com/idamacybersecurity/devsecops-container-guardrails)
