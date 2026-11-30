#!/usr/bin/env python3
"""Guarded live quarantine -> shared-role rollback demonstration against LocalStack."""

import datetime
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.auto_soar_watcher import initialize_responder

ENDPOINT = "http://127.0.0.1:4566"
REGION = "eu-north-1"
ACCOUNT = "000000000000"
WHO = "phase2-shared-role-rollback-operator"
WHY = "Phase 2 validation: restore disposable target and shared role-chain policies"

RUN_ID = uuid.uuid4().hex
USER = f"ccpd-rbc-{RUN_ID[:12]}"
ARN = f"arn:aws:iam::{ACCOUNT}:user/{USER}"
EVENT_ID = f"phase2-shared-role-rollback-{RUN_ID}"

ROLE_NAMES = [
    "cloud-control-plane-defense-developer",
    "cloud-control-plane-defense-cicd",
]
ROLE_ARNS = {
    name: f"arn:aws:iam::{ACCOUNT}:role/{name}"
    for name in ROLE_NAMES
}
DENY_POLICY = "CCPDQuarantineDenyAll"
SESSION_POLICY = "AWSRevokeOlderSessions"
BASELINE_POLICY = "CCPDBaselinePolicy"

ENV = dict(os.environ, PYTHONPATH=str(ROOT))

iam = boto3.client(
    "iam",
    endpoint_url=ENDPOINT,
    region_name=REGION,
    aws_access_key_id="test",
    aws_secret_access_key="test",
)

checks = []
failure = None
created_user = False
quarantine_snapshot = None
quarantine_verified = False
rollback_verified = False
recovery_result = None
evidence_path = None
key1 = None
key2 = None


def record(name, passed, detail=""):
    checks.append({
        "check": name,
        "passed": bool(passed),
        "detail": str(detail),
    })
    print(("PASS" if passed else "FAIL") + ": " + name, detail)
    if not passed:
        raise AssertionError(name + ": " + str(detail))


def canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), default=str
    )


def user_state():
    keys = iam.list_access_keys(UserName=USER)["AccessKeyMetadata"]
    names = iam.list_user_policies(UserName=USER)["PolicyNames"]
    policies = {
        name: canonical(
            iam.get_user_policy(
                UserName=USER, PolicyName=name
            )["PolicyDocument"]
        )
        for name in sorted(names)
    }
    return {
        "keys": {
            item["AccessKeyId"]: item["Status"]
            for item in sorted(keys, key=lambda item: item["AccessKeyId"])
        },
        "policies": policies,
    }


def role_state(role_name):
    names = iam.list_role_policies(RoleName=role_name)["PolicyNames"]
    return {
        name: canonical(
            iam.get_role_policy(
                RoleName=role_name, PolicyName=name
            )["PolicyDocument"]
        )
        for name in sorted(names)
    }


def run(args):
    return subprocess.run(
        [sys.executable, *args],
        capture_output=True,
        text=True,
        env=ENV,
        cwd=ROOT,
        timeout=90,
    )


def parse_json(result, label):
    try:
        return json.loads(result.stdout)
    except (ValueError, TypeError):
        raise AssertionError(
            f"{label}: expected JSON; exit={result.returncode}; "
            f"stdout={result.stdout[-1500:]!r}; "
            f"stderr={result.stderr[-1500:]!r}"
        )


def cleanup_owned_user():
    global created_user
    if not created_user:
        return

    for item in iam.list_access_keys(UserName=USER)["AccessKeyMetadata"]:
        iam.delete_access_key(
            UserName=USER, AccessKeyId=item["AccessKeyId"]
        )

    for name in iam.list_user_policies(UserName=USER)["PolicyNames"]:
        iam.delete_user_policy(UserName=USER, PolicyName=name)

    iam.delete_user(UserName=USER)
    created_user = False

    try:
        iam.get_user(UserName=USER)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            print("PASS: disposable IAM user removed")
            return
        raise

    raise AssertionError("cleanup verification: disposable user still exists")


def recover_if_needed():
    """Attempt rollback if the demo fails after a snapshot was returned."""
    global rollback_verified, recovery_result

    if rollback_verified or not isinstance(quarantine_snapshot, dict):
        return

    print("RECOVERY: attempting rollback of captured quarantine snapshot")

    try:
        responder = initialize_responder("config/soar.json")
        recovery_result = responder.rollback(
            quarantine_snapshot,
            requested_by=WHO,
            reason="Automatic recovery after shared-role rollback demo failure",
            execute=True,
        )
        rollback_verified = (
            recovery_result.get("status") == "ROLLBACK_VERIFIED"
            and not recovery_result.get("errors")
        )
        print(
            "RECOVERY STATUS:",
            recovery_result.get("status"),
            "verified=",
            rollback_verified,
        )
    except Exception as exc:
        recovery_result = {
            "status": "RECOVERY_EXCEPTION",
            "error_type": type(exc).__name__,
            "error": str(exc),
        }
        print("RECOVERY FAILURE:", recovery_result)


def main():
    global created_user, quarantine_snapshot, quarantine_verified
    global rollback_verified

    print("UTC:", datetime.datetime.now(datetime.timezone.utc).isoformat())
    print("Endpoint:", ENDPOINT)
    print("Disposable target:", ARN)
    print("Role chain:", ROLE_NAMES)
    print("Event ID:", EVENT_ID)

    # Validate LocalStack account and the exact shared-role baseline.
    config = json.loads((ROOT / "config/soar.json").read_text())
    record(
        "configured endpoint is the required LocalStack loopback endpoint",
        config.get("localstack_endpoint") == ENDPOINT,
        config.get("localstack_endpoint"),
    )
    record(
        "configured account is the LocalStack test account",
        config.get("expected_account_id") == ACCOUNT,
        config.get("expected_account_id"),
    )

    role_baseline = {}
    for name in ROLE_NAMES:
        role = iam.get_role(RoleName=name)["Role"]
        record(
            f"{name} resolves to expected account role ARN",
            role.get("Arn") == ROLE_ARNS[name],
            role.get("Arn"),
        )
        policies = role_state(name)
        record(
            f"{name} has no pre-existing session-revocation policy",
            SESSION_POLICY not in policies,
            sorted(policies),
        )
        record(
            f"{name} has no pre-existing quarantine DenyAll policy",
            DENY_POLICY not in policies,
            sorted(policies),
        )
        role_baseline[name] = policies

    # Confirm the expected assume-role policies are present before mutation.
    dev_policy = "cloud-control-plane-defense-developer-assume-cicd"
    cicd_policy = "cloud-control-plane-defense-cicd-assume-production"

    record(
        "developer assume-CICD policy exists in baseline",
        dev_policy in role_baseline[ROLE_NAMES[0]],
        sorted(role_baseline[ROLE_NAMES[0]]),
    )
    record(
        "CICD assume-production policy exists in baseline",
        cicd_policy in role_baseline[ROLE_NAMES[1]],
        sorted(role_baseline[ROLE_NAMES[1]]),
    )

    # Capture break-glass role state, and ensure it is not in the chain.
    break_glass_arns = config.get("break_glass_principals", [])
    record(
        "break-glass principal is excluded from requested role chain",
        not any(
            arn in break_glass_arns
            for arn in ROLE_ARNS.values()
        ),
        break_glass_arns,
    )

    break_glass_baseline = {}
    for bg_arn in break_glass_arns:
        bg_name = bg_arn.rsplit("/", 1)[-1]
        try:
            bg_role = iam.get_role(RoleName=bg_name)["Role"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
            break_glass_baseline[bg_name] = None
            record(
                f"configured break-glass role {bg_name} is absent before demo",
                True,
                "NoSuchEntity; no resource exists to mutate",
            )
            continue

        record(
            "configured break-glass role resolves to configured ARN",
            bg_role.get("Arn") == bg_arn,
            bg_role.get("Arn"),
        )
        break_glass_baseline[bg_name] = role_state(bg_name)

    # Fail closed if the generated disposable identity already exists.
    try:
        iam.get_user(UserName=USER)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    else:
        raise AssertionError(
            "generated username already exists; refusing to continue"
        )

    iam.create_user(UserName=USER)
    created_user = True

    iam.put_user_policy(
        UserName=USER,
        PolicyName=BASELINE_POLICY,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": "iam:ListUsers",
                "Resource": "*",
            }],
        }),
    )

    key1 = iam.create_access_key(UserName=USER)["AccessKey"]["AccessKeyId"]
    key2 = iam.create_access_key(UserName=USER)["AccessKey"]["AccessKeyId"]
    iam.update_access_key(
        UserName=USER, AccessKeyId=key2, Status="Inactive"
    )

    user_baseline = user_state()
    record(
        "target baseline has one active and one inactive key",
        sorted(user_baseline["keys"].values()) == ["Active", "Inactive"],
        user_baseline["keys"],
    )
    record(
        "target baseline contains only its disposable baseline policy",
        list(user_baseline["policies"]) == [BASELINE_POLICY],
        list(user_baseline["policies"]),
    )

    fixture_path = ROOT / "evidence/results/gap1-chain-revocation-alert.json"
    alert = json.loads(fixture_path.read_text(encoding="utf-8"))
    event_time = (
        datetime.datetime.now(datetime.timezone.utc)
        - datetime.timedelta(seconds=2)
    )
    alert.update({
        "account_id": ACCOUNT,
        "event_id": EVENT_ID,
        "event_time": event_time.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "caller_arn": ARN,
        "caller_type_reported": "IAMUser",
        "quarantine_principal_arn": ARN,
        "originating_principal_arn": ARN,
        "metadata": {"role_chain": ROLE_NAMES},
    })

    with tempfile.TemporaryDirectory(prefix="ccpd-shared-role-rollback-") as tmp:
        tmp = Path(tmp)
        alert_path = tmp / "alert.json"
        log_path = tmp / "quarantine-log.jsonl"
        audit_path = tmp / "rollback-audit.jsonl"
        alert_path.write_text(json.dumps(alert), encoding="utf-8")

        base = [
            "scripts/rollback_quarantine.py",
            "--event-id", EVENT_ID,
            "--requested-by", WHO,
            "--reason", WHY,
            "--log", str(log_path),
            "--audit", str(audit_path),
        ]

        try:
            # 1. Execute quarantine for the disposable user + shared role chain.
            quarantine = run([
                "soar/cloud_soar_responder.py",
                "--alert-file", str(alert_path),
                "--execute",
            ])
            qresult = parse_json(quarantine, "quarantine")

            quarantine_snapshot = qresult.get("rollback_state")
            quarantine_verified = (
                quarantine.returncode == 0
                and qresult.get("status") == "QUARANTINE_VERIFIED"
                and isinstance(quarantine_snapshot, dict)
            )

            record(
                "quarantine command exits successfully",
                quarantine.returncode == 0,
                f"exit={quarantine.returncode}",
            )
            record(
                "quarantine returns independently verified snapshot",
                quarantine_verified,
                qresult.get("status"),
            )

            if not quarantine_verified:
                raise AssertionError(
                    "quarantine was not verified; inspect output before proceeding"
                )

            record(
                "rollback snapshot identifies event and account",
                quarantine_snapshot.get("event_id") == EVENT_ID
                and quarantine_snapshot.get("account_id") == ACCOUNT,
                "event/account match",
            )

            revoked = set(qresult.get("chain_roles_revoked", []))
            record(
                "both shared roles were included in verified chain revocation",
                revoked == set(ROLE_NAMES),
                sorted(revoked),
            )

            target_during = user_state()
            record(
                "quarantine deactivated both target access keys",
                target_during["keys"].get(key1) == "Inactive"
                and target_during["keys"].get(key2) == "Inactive",
                target_during["keys"],
            )
            record(
                "target has both quarantine policies",
                {DENY_POLICY, SESSION_POLICY}.issubset(
                    target_during["policies"]
                ),
                sorted(target_during["policies"]),
            )
            record(
                "target baseline policy remains unchanged",
                target_during["policies"].get(BASELINE_POLICY)
                == user_baseline["policies"].get(BASELINE_POLICY),
                BASELINE_POLICY,
            )

            role_during = {}
            for name in ROLE_NAMES:
                current = role_state(name)
                role_during[name] = current
                record(
                    f"{name} received session-revocation policy",
                    SESSION_POLICY in current,
                    sorted(current),
                )
                record(
                    f"{name} did not receive target DenyAll policy",
                    DENY_POLICY not in current,
                    sorted(current),
                )
                for policy_name, document in role_baseline[name].items():
                    record(
                        f"{name} preserved unrelated policy {policy_name} during quarantine",
                        current.get(policy_name) == document,
                        policy_name,
                    )

            for bg_name, baseline in break_glass_baseline.items():
                if baseline is None:
                    try:
                        iam.get_role(RoleName=bg_name)
                        still_absent = False
                    except ClientError as exc:
                        if exc.response["Error"]["Code"] != "NoSuchEntity":
                            raise
                        still_absent = True
                    record(
                        f"break-glass role {bg_name} remains absent during quarantine",
                        still_absent,
                        "absence preserved",
                    )
                else:
                    current = role_state(bg_name)
                    record(
                        f"break-glass role {bg_name} remains unchanged during quarantine",
                        current == baseline,
                        sorted(current),
                    )

            # Persist the genuine verified execution snapshot for the CLI.
            log_record = dict(qresult)
            log_record["mode"] = "EXECUTE"
            log_path.write_text(
                json.dumps(log_record, default=str) + "\n",
                encoding="utf-8",
            )
            os.chmod(log_path, 0o600)

            # 2. Dry-run must list target and both shared roles, with no mutation.
            dry = run(base)
            dry_result = parse_json(dry, "rollback dry-run")

            record(
                "rollback dry-run exits successfully",
                dry.returncode == 0
                and dry_result.get("status") == "ROLLBACK_DRY_RUN",
                dry_result.get("status"),
            )
            record(
                "dry-run reports no mutations",
                dry_result.get("mutations_performed") is False,
                dry_result.get("mutations_performed"),
            )

            plans = dry_result.get("planned_actions", [])
            planned_principals = {
                item.get("principal") for item in plans
            }
            expected_principals = {ARN, *ROLE_ARNS.values()}
            record(
                "dry-run includes disposable user and both shared roles",
                expected_principals.issubset(planned_principals),
                sorted(planned_principals),
            )

            def planned_policy_names(principal):
                for item in plans:
                    if item.get("principal") == principal:
                        return {
                            policy.get("policy_name")
                            for policy in item.get("policies", [])
                        }
                return set()

            record(
                "dry-run plans removal of both target quarantine policies",
                {DENY_POLICY, SESSION_POLICY}.issubset(
                    planned_policy_names(ARN)
                ),
                sorted(planned_policy_names(ARN)),
            )

            for name, role_arn in ROLE_ARNS.items():
                record(
                    f"dry-run plans restoration/removal of {name} session policy",
                    SESSION_POLICY in planned_policy_names(role_arn),
                    sorted(planned_policy_names(role_arn)),
                )

            planned_keys = next(
                (
                    item.get("access_keys", [])
                    for item in plans
                    if item.get("principal") == ARN
                ),
                [],
            )
            record(
                "dry-run plans reactivation of only originally active key",
                planned_keys == [{
                    "access_key_id": key1,
                    "operation": "reactivate_originally_active_key",
                }],
                planned_keys,
            )

            record(
                "dry-run leaves target state unchanged",
                user_state() == target_during,
                "target unchanged",
            )
            record(
                "dry-run leaves both shared role states unchanged",
                all(role_state(name) == role_during[name]
                    for name in ROLE_NAMES),
                "shared roles unchanged",
            )

            # 3. Execute rollback through the actual CLI.
            execute = run(base + ["--execute"])
            execute_result = parse_json(execute, "rollback execute")

            record(
                "rollback execution exits successfully",
                execute.returncode == 0,
                f"exit={execute.returncode}",
            )
            rollback_verified = (
                execute_result.get("status") == "ROLLBACK_VERIFIED"
                and not execute_result.get("errors")
            )
            record(
                "rollback reports verified restoration",
                rollback_verified,
                execute_result.get("status"),
            )
            record(
                "rollback reports verified restoration actions",
                bool(execute_result.get("verified_restorations"))
                and not execute_result.get("errors"),
                execute_result.get("verified_restorations"),
            )

            target_after = user_state()
            record(
                "original target access-key states restored",
                target_after["keys"] == user_baseline["keys"],
                target_after["keys"],
            )
            record(
                "original target inline policies restored exactly",
                target_after["policies"] == user_baseline["policies"],
                sorted(target_after["policies"]),
            )
            record(
                "target quarantine policies removed",
                DENY_POLICY not in target_after["policies"]
                and SESSION_POLICY not in target_after["policies"],
                sorted(target_after["policies"]),
            )

            for name in ROLE_NAMES:
                restored = role_state(name)
                record(
                    f"{name} restored exactly to its original policy state",
                    restored == role_baseline[name],
                    sorted(restored),
                )
                record(
                    f"{name} session-revocation policy removed/restored",
                    SESSION_POLICY not in restored
                    or restored.get(SESSION_POLICY)
                    == role_baseline[name].get(SESSION_POLICY),
                    SESSION_POLICY,
                )

            for bg_name, baseline in break_glass_baseline.items():
                if baseline is None:
                    try:
                        iam.get_role(RoleName=bg_name)
                        still_absent = False
                    except ClientError as exc:
                        if exc.response["Error"]["Code"] != "NoSuchEntity":
                            raise
                        still_absent = True
                    record(
                        f"break-glass role {bg_name} remains absent after rollback",
                        still_absent,
                        "absence preserved",
                    )
                else:
                    current = role_state(bg_name)
                    record(
                        f"break-glass role {bg_name} unchanged after rollback",
                        current == baseline,
                        sorted(current),
                    )

            # 4. Audit attribution.
            audit_lines = [
                json.loads(line)
                for line in audit_path.read_text(
                    encoding="utf-8"
                ).splitlines()
                if line.strip()
            ]
            successful_audits = [
                item for item in audit_lines
                if item.get("status") == "ROLLBACK_VERIFIED"
                and item.get("execution_requested") is True
            ]
            record(
                "rollback execution audit record exists",
                len(successful_audits) == 1,
                f"successful execution records={len(successful_audits)}",
            )

            audit_record = (
                successful_audits[0] if successful_audits else {}
            )
            audit_details = audit_record.get("audit", {})
            record(
                "audit records operator and reason",
                audit_details.get("requested_by") == WHO
                and audit_details.get("reason") == WHY,
                {
                    "requested_by": audit_details.get("requested_by"),
                    "reason": audit_details.get("reason"),
                },
            )

            # 5. Duplicate execution must be refused without changing state.
            second = run(base + ["--execute"])
            second_result = parse_json(second, "second rollback")
            record(
                "duplicate rollback is refused as already completed",
                second.returncode == 1
                and second_result.get("status") == "ROLLBACK_REJECTED"
                and second_result.get("reason")
                == "event_already_rollback_verified",
                second_result,
            )

            record(
                "duplicate attempt leaves target unchanged",
                user_state() == user_baseline,
                "target remains restored",
            )
            record(
                "duplicate attempt leaves shared roles unchanged",
                all(role_state(name) == role_baseline[name]
                    for name in ROLE_NAMES),
                "shared roles remain restored",
            )
            record(
                "audit contains dry-run and verified execution",
                any(item.get("status") == "ROLLBACK_DRY_RUN"
                    for item in audit_lines)
                and any(item.get("status") == "ROLLBACK_VERIFIED"
                        for item in audit_lines),
                [item.get("status") for item in audit_lines],
            )

        finally:
            # If any assertion fails after a snapshot was captured, attempt
            # direct responder rollback before deleting the disposable user.
            if not rollback_verified and quarantine_snapshot is not None:
                recover_if_needed()

    # Cleanup only the unique disposable user created by this run.
    cleanup_owned_user()


try:
    main()
except Exception as exc:
    failure = f"{type(exc).__name__}: {exc}"
    print("DEMO FAILURE:", failure)
finally:
    # Retry cleanup if main failed before its normal cleanup point.
    try:
        cleanup_owned_user()
    except Exception as exc:
        failure = failure or f"CleanupFailure: {type(exc).__name__}: {exc}"
        print("CLEANUP FAILURE:", failure)

    timestamp = datetime.datetime.now(
        datetime.timezone.utc
    ).strftime("%Y%m%dT%H%M%SZ")
    evidence_dir = ROOT / "evidence/phase2/gapfill"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    evidence_path = evidence_dir / (
        f"rollback-shared-role-live-{timestamp}.json"
    )

    evidence = {
        "recorded_at": datetime.datetime.now(
            datetime.timezone.utc
        ).isoformat(),
        "event_id": EVENT_ID,
        "disposable_principal": ARN,
        "shared_role_arns": ROLE_ARNS,
        "endpoint": ENDPOINT,
        "checks": checks,
        "passed": sum(1 for item in checks if item["passed"]),
        "failed": sum(1 for item in checks if not item["passed"]),
        "failure": failure,
        "rollback_verified": rollback_verified,
        "recovery_result": recovery_result,
        "cleanup_verified": not created_user,
    }

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(evidence_path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(evidence, handle, indent=2, sort_keys=True)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())

    dir_fd = os.open(evidence_dir, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)

    digest = hashlib.sha256(evidence_path.read_bytes()).hexdigest()
    print("EVIDENCE:", evidence_path.relative_to(ROOT))
    print("SHA256:", digest)
    print("CHECKS:", evidence["passed"], "passed;",
          evidence["failed"], "failed")
    print("ROLLBACK VERIFIED:", rollback_verified)
    print("CLEANUP VERIFIED:", evidence["cleanup_verified"])

if failure:
    raise SystemExit(1)
