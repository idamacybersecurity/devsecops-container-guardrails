#!/usr/bin/env python3
"""Deterministic, sequence-level evaluation of Phase 3 detector quality."""

import csv
import hashlib
import json
import random
import statistics
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from detector.cloud_control_plane_detector import CloudControlPlaneDetector


ROOT = Path(__file__).resolve().parents[1]
FIXTURE_PATH = (
    ROOT / "evidence/phase3/deliverable-1/fixtures/"
    "adversary-matrix-fixtures.json"
)
OUTPUT_PATH = (
    ROOT / "evidence/phase3/deliverable-2/"
    "detection-quality-results.json"
)

SEED = 20261203
BENIGN_CASES = 1000
EVENTS_PER_BENIGN_CASE = 5
ACCOUNT = "000000000000"
REGION = "eu-north-1"
BASE_TIME = datetime(2026, 12, 3, 10, 0, tzinfo=timezone.utc)


def make_event(event_id, name, source, timestamp, caller, request=None):
    stamp = timestamp.isoformat().replace("+00:00", "Z")
    return {
        "version": "0",
        "id": f"phase3-eval-envelope-{event_id}",
        "detail-type": "AWS API Call via CloudTrail",
        "source": f"aws.{source.split('.')[0]}",
        "account": ACCOUNT,
        "time": stamp,
        "region": REGION,
        "resources": [],
        "detail": {
            "eventID": event_id,
            "eventTime": stamp,
            "eventSource": source,
            "eventName": name,
            "recipientAccountId": ACCOUNT,
            "userIdentity": {
                "type": "AssumedRole",
                "arn": caller,
                "accountId": ACCOUNT,
            },
            "requestParameters": request or {},
            "responseElements": {},
        },
    }


def is_security_alert(alert):
    return alert.get("severity") in {"HIGH", "CRITICAL"}


def metric(numerator, denominator):
    return numerator / denominator if denominator else None


def score(tp, fp, fn, tn):
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": metric(tp, tp + fp),
        "recall": metric(tp, tp + fn),
        "false_positive_rate": metric(fp, fp + tn),
    }


def security_alert_counts(alerts):
    """Count HIGH/CRITICAL alerts by detection type."""
    return Counter(
        alert["detection_type"]
        for alert in alerts
        if is_security_alert(alert)
    )


def security_alert_types(alerts):
    """Return distinct HIGH/CRITICAL detection types in one sequence."""
    return set(security_alert_counts(alerts))


def benign_templates(rng, case_index):
    """Generate varied five-event read-only sequences deterministically."""
    suffix = f"{case_index}-{rng.randrange(1_000_000_000)}"
    caller = (
        "arn:aws:sts::000000000000:assumed-role/"
        f"cloud-control-plane-defense-developer/benign-{suffix}"
    )

    # Curated read-only operations drawn from the existing benign test
    # patterns. Only one GetSecretValue operation exists in this pool.
    operations = [
        ("GetRole", "iam.amazonaws.com", {}),
        ("ListUsers", "iam.amazonaws.com", {}),
        ("GetUser", "iam.amazonaws.com", {"userName": f"developer-{suffix}"}),
        ("DescribeKey", "kms.amazonaws.com", {}),
        ("GetKeyRotationStatus", "kms.amazonaws.com", {}),
        ("ListAliases", "kms.amazonaws.com", {}),
        ("ListBuckets", "s3.amazonaws.com", {}),
        ("GetBucketLocation", "s3.amazonaws.com", {"bucketName": f"app-{suffix}"}),
        ("GetBucketVersioning", "s3.amazonaws.com", {"bucketName": f"app-{suffix}"}),
        ("DescribeTrails", "cloudtrail.amazonaws.com", {}),
        ("GetTrailStatus", "cloudtrail.amazonaws.com", {"name": "management-trail"}),
        ("GetEventSelectors", "cloudtrail.amazonaws.com", {"trailName": "management-trail"}),
        ("DescribeEventBus", "events.amazonaws.com", {}),
        ("GetParameters", "ssm.amazonaws.com", {"Names": [f"/app/{suffix}"]}),
        ("GetSecretValue", "secretsmanager.amazonaws.com", {"secretId": f"authorized-{suffix}"}),
    ]

    return caller, rng.sample(operations, EVENTS_PER_BENIGN_CASE)


def evaluate():
    rng = random.Random(SEED)
    fixture_data = json.loads(FIXTURE_PATH.read_text())
    scenarios = fixture_data["scenarios"]

    # Only scenarios explicitly labelled detected are positive ground truth.
    attack_cases = [
        item for item in scenarios
        if item.get("coverage") == "detected"
        and item.get("expected_alert_counts")
    ]
    CURRENT_NOTES = {
        "T1548.005": "After the matrix was recorded, a project-specific privileged AssumeRole-chain heuristic (HIGH privileged_role_chain) was implemented. It is not scored as a positive because it relies on role-name conventions and does not evaluate effective IAM permissions.",
        "T1078.004": "After the matrix was recorded, successful role assumptions are checked against configured expected-caller relationships. Detection applies only where those relationships are configured; otherwise the result is INFO telemetry. Not scored as a positive.",
        "T1098.004": "Detects EC2 Instance Connect SendSSHPublicKey attempts as a proxy event; containment-ineligible. Does not prove persistent authorized_keys modification.",
        "T1552.001": "Detects successful S3 GetObject requests for credential-oriented filename patterns; containment-ineligible. A filename is an indicator, not proof that the object contains credentials.",
    }

    excluded = [
        {
            "technique": item["technique"],
            "name": item["name"],
            "coverage": item.get("coverage"),
            "reason": "Not labelled as a confirmed detected positive case",
            "current_implementation_note": CURRENT_NOTES.get(item["technique"]),
        }
        for item in scenarios if item not in attack_cases
    ]

    technique_rows = []
    all_attack_alert_types = Counter()
    attack_latencies_ms = []

    for scenario in attack_cases:
        detector = CloudControlPlaneDetector()
        observed = []
        start = time.perf_counter_ns()
        first_alert_ms = None

        for event in scenario["events"]:
            event_start = time.perf_counter_ns()
            alerts = detector.process_event(event)
            event_end = time.perf_counter_ns()
            observed.extend(alerts)

            if first_alert_ms is None and any(map(is_security_alert, alerts)):
                first_alert_ms = (event_end - start) / 1_000_000

        expected_counts = Counter({
            name: count
            for name, count in scenario["expected_alert_counts"].items()
            if count > 0 and name != "role_assumption"
        })
        actual_counts = security_alert_counts(observed)

        # Require exact alert-type and count equality.
        matched = actual_counts == expected_counts

        if first_alert_ms is not None:
            attack_latencies_ms.append(first_alert_ms)

        all_attack_alert_types.update(actual_counts)

        technique_rows.append({
            "technique": scenario["technique"],
            "name": scenario["name"],
            "expected_alert_counts": dict(expected_counts),
            "observed_alert_counts": dict(actual_counts),
            "detected": matched,
            "local_time_to_first_security_alert_ms": first_alert_ms,
        })

    # Each benign case gets a fresh detector to isolate sequence ground truth.
    benign_fp = 0
    benign_fp_by_type = Counter()
    benign_processing_ms = []
    benign_sequence_signatures = set()
    benign_operation_counts = Counter()
    benign_secret_read_counts = []

    for case_index in range(BENIGN_CASES):
        caller, sequence = benign_templates(rng, case_index)

        # Measure diversity by ordered API operation and event source.
        signature = tuple((name, source) for name, source, _ in sequence)
        benign_sequence_signatures.add(signature)
        benign_operation_counts.update(name for name, _, _ in sequence)
        benign_secret_read_counts.append(
            sum(name == "GetSecretValue" for name, _, _ in sequence)
        )

        detector = CloudControlPlaneDetector()
        case_alerts = []

        for event_index, (name, source, request) in enumerate(sequence):
            event = make_event(
                event_id=f"benign-{case_index}-{event_index}",
                name=name,
                source=source,
                timestamp=BASE_TIME + timedelta(
                    seconds=case_index * 10 + event_index
                ),
                caller=caller,
                request=request,
            )
            start = time.perf_counter_ns()
            alerts = detector.process_event(event)
            elapsed = (time.perf_counter_ns() - start) / 1_000_000
            benign_processing_ms.append(elapsed)
            case_alerts.extend(alerts)

        security_alerts = [
            alert for alert in case_alerts if is_security_alert(alert)
        ]
        if security_alerts:
            benign_fp += 1
            # Count each detection type at most once per benign sequence.
            benign_fp_by_type.update(security_alert_types(case_alerts))

    tp = sum(row["detected"] for row in technique_rows)
    fn = len(technique_rows) - tp
    fp = benign_fp
    tn = BENIGN_CASES - fp

    # Per-technique false positives are counted against the same benign set.
    for row in technique_rows:
        detection_types = set(row["expected_alert_counts"])
        row["false_positive_benign_sequences_by_detection_type"] = {
            detection_type: benign_fp_by_type[detection_type]
            for detection_type in sorted(detection_types)
        }

    fixture_hash = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    result = {
        "schema_version": 1,
        "seed": SEED,
        "evaluation_unit": "independent event sequence",
        "evaluation_scope": "limited fixture evaluation; not a production performance estimate",
        "positive_ground_truth_rule": (
            "Only fixture scenarios with coverage='detected' and a "
            "non-empty expected_alert_counts map are positive cases."
        ),
        "security_alert_rule": "severity HIGH or CRITICAL; INFO excluded",
        "time_metric_definition": (
            "Monotonic elapsed time from first event submission in a "
            "sequence to the first HIGH/CRITICAL alert. Local detector "
            "processing only; excludes CloudTrail delivery, queues, watcher "
            "and SOAR."
        ),
        "attack_cases": len(attack_cases),
        "excluded_matrix_scenarios": excluded,
        "benign_cases": BENIGN_CASES,
        "events_per_benign_case": EVENTS_PER_BENIGN_CASE,
        "benign_event_count": BENIGN_CASES * EVENTS_PER_BENIGN_CASE,
        "benign_workload_diversity": {
            "signature_definition": "ordered API operation and event source; request parameter values excluded",
            "unique_sequences": len(benign_sequence_signatures),
            "duplicate_sequences": BENIGN_CASES - len(benign_sequence_signatures),
            "distinct_api_operations": len(benign_operation_counts),
            "operation_counts": dict(sorted(benign_operation_counts.items())),
            "secret_read_events": sum(benign_secret_read_counts),
            "maximum_secret_reads_per_sequence": max(benign_secret_read_counts, default=0),
        },
        "benign_false_positive_cases": benign_fp,
        "benign_false_positive_detection_types": dict(benign_fp_by_type),
        "aggregate": score(tp, fp, fn, tn),
        "per_technique": technique_rows,
        "local_time_to_first_security_alert_ms": {
            "samples": len(attack_latencies_ms),
            "median": (
                statistics.median(attack_latencies_ms)
                if attack_latencies_ms else None
            ),
            "p95": (
                sorted(attack_latencies_ms)[
                    min(len(attack_latencies_ms) - 1,
                        int(0.95 * len(attack_latencies_ms)))
                ] if attack_latencies_ms else None
            ),
        },
        "benign_event_processing_latency_ms": {
            "samples": len(benign_processing_ms),
            "median": statistics.median(benign_processing_ms),
            "p95": sorted(benign_processing_ms)[
                min(len(benign_processing_ms) - 1,
                    int(0.95 * len(benign_processing_ms)))
            ],
        },
        "fixture_sha256": fixture_hash,
    }

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_PATH.write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    output = evaluate()
    print(json.dumps({
        "attack_cases": output["attack_cases"],
        "benign_cases": output["benign_cases"],
        "aggregate": output["aggregate"],
        "local_time_to_first_security_alert_ms":
            output["local_time_to_first_security_alert_ms"],
        "output": str(OUTPUT_PATH.relative_to(ROOT)),
    }, indent=2))
