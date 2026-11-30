"""Run ten simulated SOAR containment attacks and preserve every result."""

import argparse
import json
import os
import statistics
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import boto3

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from soar.benchmark_evidence import write_json_atomic
from soar.cloud_soar_responder import CloudSOARResponder

GATE_SECONDS = float(os.environ.get("SOAR_BENCHMARK_GATE_SECONDS", "1.0"))
ENDPOINT = "http://127.0.0.1:4566"
REGION = "eu-north-1"
USER = "ccpd-soar-benchmark-20261117"
ACCOUNT = "000000000000"
EXPECTED_ARN = f"arn:aws:iam::{ACCOUNT}:user/{USER}"
DENY_NAME = "CCPDQuarantineDenyAll"
SESSION_NAME = "AWSRevokeOlderSessions"
REPORT = Path(os.environ.get(
    "SOAR_BENCHMARK_REPORT",
    "evidence/runtime/soar-ten-run-benchmark.json",
))


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def record_interrupted_run(results, current_result, exc):
    """Preserve an in-progress run once when the benchmark is interrupted."""
    if current_result is None:
        return None

    if not any(item is current_result for item in results):
        current_result["status"] = "INTERRUPTED"
        current_result["error"] = (
            f"{type(exc).__name__}: interrupted during this run"
        )
        results.append(current_result)

    return None


def build_report(status, results, error=None, started_at=None):
    """Build an accurate report from completed and interrupted attempts."""
    passed = sum(item["status"] == "PASS" for item in results)
    verified = sum(
        bool(item.get("independent_verification"))
        and all(item["independent_verification"].values())
        for item in results
    )

    durations = [
        item["execution_duration_seconds"]
        for item in results
        if isinstance(item.get("execution_duration_seconds"), (int, float))
    ]
    latencies = [
        item["synthetic_event_to_verified_seconds"]
        for item in results
        if isinstance(
            item.get("synthetic_event_to_verified_seconds"), (int, float)
        )
    ]
    under_one_second = sum(value < 1.0 for value in durations)

    report = {
        "benchmark": "10 consecutive simulated SOAR containment attacks",
        "environment": "LocalStack",
        "target_user": USER,
        "target_arn": EXPECTED_ARN,
        "runs_requested": 10,
        "runs_attempted": len(results),
        "runs_completed": len(results) - sum(
            item["status"] == "INTERRUPTED" for item in results
        ),
        "runs_passed": passed,
        "runs_failed": sum(item["status"] == "FAIL" for item in results),
        "runs_interrupted": sum(
            item["status"] == "INTERRUPTED" for item in results
        ),
        "runs_not_started": max(0, 10 - len(results)),
        "runs_security_verified": verified,
        "runs_under_one_second": under_one_second,
        "runs_over_one_second": len(durations) - under_one_second,
        "timing_statistics_population": (
            "all runs with recorded timing, including failed runs"
        ),
        "success_criteria": {
            "quarantine_verified": True,
            "independent_readback_all_three_controls": True,
            "execution_duration_below_one_second": True,
            "synthetic_event_to_verified_latency_below_one_second": True,
        },
        "execution_duration_seconds": {
            "mean": statistics.mean(durations) if durations else None,
            "median": statistics.median(durations) if durations else None,
            "maximum": max(durations) if durations else None,
        },
        "synthetic_event_to_verified_seconds": {
            "mean": statistics.mean(latencies) if latencies else None,
            "median": statistics.median(latencies) if latencies else None,
            "maximum": max(latencies) if latencies else None,
        },
        "results": results,
        "status": status,
        "started_at": started_at,
        "completed_at": utc_now() if status != "RUNNING" else None,
    }

    if error:
        report["error"] = error

    return report


class TimedIAMClient:
    """Measure complete IAM client calls, including SDK retries."""

    def __init__(self, client):
        self._client = client
        self.timings = []

    def __getattr__(self, name):
        operation = getattr(self._client, name)

        if not callable(operation):
            return operation

        def measured_call(*args, **kwargs):
            started = time.perf_counter()
            error = None
            try:
                return operation(*args, **kwargs)
            except Exception as exc:
                error = type(exc).__name__
                raise
            finally:
                self.timings.append({
                    "operation": name,
                    "duration_seconds": time.perf_counter() - started,
                    "error": error,
                })

        return measured_call


def main():
    parser = argparse.ArgumentParser(
        description="Run the ten-run SOAR containment benchmark."
    )
    parser.add_argument(
        "--preflight-only",
        action="store_true",
        help="Validate configuration and disposable IAM identity without running attacks.",
    )
    args = parser.parse_args()

    results = []
    current_result = None
    started_at = utc_now()
    status = "RUNNING"

    def persist(current_status=None, error=None):
        write_json_atomic(
            REPORT,
            build_report(
                current_status or status,
                results,
                error=error,
                started_at=started_at,
            ),
        )

    # Create a durable initial record before configuration or AWS preflight.
    persist()

    try:
        config_path = PROJECT_ROOT / "config" / "soar.json"
        with config_path.open(encoding="utf-8") as handle:
            config = json.load(handle)

        if not isinstance(config.get("break_glass_principals"), list):
            raise ValueError("invalid break_glass_principals configuration")
        if not isinstance(config.get("session_revocation_buffer_seconds"), (int, float)):
            raise ValueError("invalid session_revocation_buffer_seconds configuration")

        session = boto3.Session(
            aws_access_key_id="test",
            aws_secret_access_key="test",
            region_name=REGION,
        )
        iam = session.client("iam", endpoint_url=ENDPOINT)

        user_record = iam.get_user(UserName=USER)["User"]
        if user_record["Arn"] != EXPECTED_ARN:
            raise RuntimeError("benchmark user ARN mismatch")

        keys = iam.list_access_keys(UserName=USER)["AccessKeyMetadata"]
        if len(keys) != 1:
            raise RuntimeError(
                "expected exactly one disposable benchmark key, "
                f"found {len(keys)}"
            )
        key_id = keys[0]["AccessKeyId"]

        timed_iam = TimedIAMClient(iam)
        responder = CloudSOARResponder(
            iam_client=timed_iam,
            expected_account_id=ACCOUNT,
            break_glass_principals=config["break_glass_principals"],
            deny_policy_name=DENY_NAME,
            session_policy_name=SESSION_NAME,
            session_buffer_seconds=config["session_revocation_buffer_seconds"],
        )

        if args.preflight_only:
            status = "PREFLIGHT_OK"
            persist()
            print("PASS: configuration and disposable IAM identity preflight")
            print("Evidence:", REPORT)
            print("Evidence mode:", oct(REPORT.stat().st_mode & 0o777))
            return 0

        def reset_target():
            existing = iam.list_user_policies(UserName=USER)["PolicyNames"]
            for name in (DENY_NAME, SESSION_NAME):
                if name in existing:
                    iam.delete_user_policy(UserName=USER, PolicyName=name)

            iam.update_access_key(
                UserName=USER,
                AccessKeyId=key_id,
                Status="Active",
            )

            policies = iam.list_user_policies(UserName=USER)["PolicyNames"]
            key_records = iam.list_access_keys(UserName=USER)["AccessKeyMetadata"]
            if DENY_NAME in policies or SESSION_NAME in policies:
                raise RuntimeError(
                    "reset_failed: containment policy remains attached"
                )
            if (
                len(key_records) != 1
                or key_records[0]["Status"] != "Active"
            ):
                raise RuntimeError("reset_failed: benchmark key is not active")

        def verify_containment():
            policies = iam.list_user_policies(UserName=USER)["PolicyNames"]
            if DENY_NAME not in policies or SESSION_NAME not in policies:
                raise RuntimeError(
                    "verification_failed: required policy missing"
                )

            deny = iam.get_user_policy(
                UserName=USER, PolicyName=DENY_NAME
            )["PolicyDocument"]
            statements = deny.get("Statement", [])
            if isinstance(statements, dict):
                statements = [statements]

            deny_ok = any(
                item.get("Effect") == "Deny"
                and item.get("Action") == "*"
                and item.get("Resource") == "*"
                for item in statements
            )
            if not deny_ok:
                raise RuntimeError(
                    "verification_failed: DenyAll document incorrect"
                )

            revoke = iam.get_user_policy(
                UserName=USER, PolicyName=SESSION_NAME
            )["PolicyDocument"]
            statements = revoke.get("Statement", [])
            if isinstance(statements, dict):
                statements = [statements]

            revoke_ok = any(
                item.get("Effect") == "Deny"
                and item.get("Action") == "*"
                and item.get("Resource") == "*"
                and item.get("Condition", {}).get("DateLessThan", {}).get(
                    "aws:TokenIssueTime"
                )
                for item in statements
            )
            if not revoke_ok:
                raise RuntimeError(
                    "verification_failed: session policy incorrect"
                )

            key_records = iam.list_access_keys(UserName=USER)["AccessKeyMetadata"]
            if len(key_records) != 1 or key_records[0]["Status"] != "Inactive":
                raise RuntimeError(
                    "verification_failed: key is not inactive"
                )

            return {
                "explicit_deny_all": True,
                "session_revocation_policy": True,
                "all_access_keys_inactive": True,
            }

        print("=== TEN CONSECUTIVE SIMULATED SOAR RESPONDER RUNS ===")
        print("Target:", USER)
        print("Scope: LocalStack only; disposable IAM identity")

        for run_number in range(1, 11):
            result = {
                "run": run_number,
                "event_id": str(uuid.uuid4()),
                "status": "FAIL",
            }
            current_result = result

            try:
                reset_target()

                event_time = datetime.now(timezone.utc)
                alert = {
                    "event_id": result["event_id"],
                    "event_time": event_time.isoformat(),
                    "account_id": ACCOUNT,
                    "detection_type": "iam_privilege_escalation",
                    "severity": "HIGH",
                    "caller_arn": EXPECTED_ARN,
                    "originating_principal_arn": EXPECTED_ARN,
                    "quarantine_principal_arn": EXPECTED_ARN,
                }

                timed_iam.timings.clear()
                response = responder.execute(alert)
                result["iam_api_timings"] = list(timed_iam.timings)
                result.update({
                    "synthetic_event_time": alert["event_time"],
                    "status": response["status"],
                    "execution_duration_seconds":
                        response["execution_duration_seconds"],
                    "synthetic_event_to_verified_seconds":
                        response["event_to_verified_seconds"],
                    "clock_anomaly": response["clock_anomaly"],
                    "responder_verified_controls": response["verified_controls"],
                    "errors": response["errors"],
                })

                if response["status"] != "QUARANTINE_VERIFIED":
                    raise RuntimeError("responder did not verify quarantine")
                if response["errors"]:
                    raise RuntimeError("responder reported errors")

                independent = verify_containment()
                result["independent_verification"] = independent

                if not all(independent.values()):
                    raise RuntimeError(
                        "independent containment verification failed"
                    )

                execution = response["execution_duration_seconds"]
                if execution >= GATE_SECONDS:
                    raise RuntimeError(
                        f"SOAR execution duration met or exceeded "
                        f"the {GATE_SECONDS}s gate"
                    )

                latency = response["event_to_verified_seconds"]
                if latency is None or latency < 0 or latency >= GATE_SECONDS:
                    raise RuntimeError(
                        "event-to-verification latency was outside the "
                        f"0 to {GATE_SECONDS}s gate"
                    )

                result["status"] = "PASS"
                print(
                    f"Run {run_number:02d}: PASS | "
                    f"execution={execution:.6f}s | "
                    f"event_to_verified={latency:.6f}s | "
                    "independent controls=3/3"
                )

            except Exception as exc:
                result["status"] = "FAIL"
                result["error"] = f"{type(exc).__name__}: {exc}"
                print(f"Run {run_number:02d}: FAIL | {result['error']}")

            results.append(result)
            current_result = None

            # Persist each completed run before beginning the next one.
            persist()

        passed = sum(item["status"] == "PASS" for item in results)
        status = "PASS" if passed == 10 else "FAIL"
        persist()

        report = build_report(status, results, started_at=started_at)
        print()
        print("=== BENCHMARK SUMMARY ===")
        print(f"Passed all benchmark criteria: {passed}/10")
        print(f"Failed benchmark criteria: {10 - passed}/10")
        print(f"Security independently verified: {report['runs_security_verified']}/10")
        print(f"Under one second: {report['runs_under_one_second']}/10")
        print("Mean execution:", report["execution_duration_seconds"]["mean"])
        print("Maximum execution:", report["execution_duration_seconds"]["maximum"])
        print(
            "Mean synthetic event-to-verified:",
            report["synthetic_event_to_verified_seconds"]["mean"],
        )
        print(
            "Maximum synthetic event-to-verified:",
            report["synthetic_event_to_verified_seconds"]["maximum"],
        )
        print("Evidence:", REPORT)
        print("Evidence mode:", oct(REPORT.stat().st_mode & 0o777))

        if status != "PASS":
            print("FAIL: ten consecutive successful runs not achieved")
            return 1

        print("PASS: all ten SOAR containment runs independently verified")
        return 0

    except (KeyboardInterrupt, SystemExit) as exc:
        status = "INTERRUPTED"
        current_result = record_interrupted_run(results, current_result, exc)
        try:
            persist(
                status,
                error=f"{type(exc).__name__}: benchmark interrupted",
            )
        except Exception as write_error:
            print(
                f"CRITICAL: unable to persist interruption evidence: {write_error}",
                file=sys.stderr,
            )
        if isinstance(exc, KeyboardInterrupt):
            print("FAIL: benchmark interrupted; partial evidence preserved")
            return 130
        raise

    except Exception as exc:
        status = "PREFLIGHT_FAILED" if not results else "FAIL"
        try:
            persist(status, error=f"{type(exc).__name__}: {exc}")
        except Exception as write_error:
            print(
                f"CRITICAL: unable to persist failure evidence: {write_error}",
                file=sys.stderr,
            )
            raise
        print(f"FAIL: {type(exc).__name__}: {exc}", file=sys.stderr)
        print("Failure evidence:", REPORT, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
