"""Restricted Phase 4 real AWS containment planning."""

import argparse
import json
from pathlib import Path

import boto3
from botocore.config import Config

from soar.cloud_soar_responder import (
    CloudSOARResponder,
    ResponderError,
)

from soar.cloudtrail_provenance import (
    CLOUDTRAIL_REGION,
    CLOUDTRAIL_ENDPOINT,
    verify_cloudtrail_event,
)


ACCOUNT_ID = "610287664222"
PROFILE = "phase4"
REGION = "eu-north-1"

VALIDATOR_ARN = (
    f"arn:aws:iam::{ACCOUNT_ID}:"
    "user/phase4-security-validator"
)

TARGET_ARN = (
    f"arn:aws:iam::{ACCOUNT_ID}:"
    "user/phase4-test-target"
)


def validate_scope(alert):
    if not isinstance(alert, dict):
        raise ResponderError("invalid_alert")

    if alert.get("account_id") != ACCOUNT_ID:
        raise ResponderError("account_mismatch")

    if alert.get("detection_type") != "iam_privilege_escalation":
        raise ResponderError("detection_outside_phase4_scope")

    for field in (
        "caller_arn",
        "originating_principal_arn",
        "quarantine_principal_arn",
    ):
        if alert.get(field) != TARGET_ARN:
            raise ResponderError("principal_outside_phase4_scope")


def revalidate_target_identity(iam, alert):
    """Revalidate the immutable identity of the scoped target."""
    validate_scope(alert)

    if iam.meta.endpoint_url != "https://iam.amazonaws.com":
        raise ResponderError("unexpected_iam_endpoint")

    principal_id = alert.get("caller_principal_id")

    if (
        not isinstance(principal_id, str)
        or not principal_id
        or principal_id != principal_id.strip()
    ):
        raise ResponderError("immutable_principal_id_missing")

    username = TARGET_ARN.rsplit("/", 1)[-1]

    try:
        user = iam.get_user(UserName=username)["User"]
    except Exception as exc:
        raise ResponderError(
            "target_identity_revalidation_failed"
        ) from exc

    if not isinstance(user, dict):
        raise ResponderError("target_identity_response_invalid")

    if user.get("Arn") != TARGET_ARN:
        raise ResponderError("resolved_target_mismatch")

    if user.get("UserName") != username:
        raise ResponderError("resolved_username_mismatch")

    if user.get("UserId") != principal_id:
        raise ResponderError("immutable_principal_id_mismatch")

    return {
        "arn": TARGET_ARN,
        "username": username,
        "principal_id": principal_id,
    }


def build_responder(*, with_cloudtrail=False):
    config = Config(
        ignore_configured_endpoint_urls=True
    )

    session = boto3.Session(
        profile_name=PROFILE,
        region_name=REGION,
    )

    sts = session.client("sts", config=config)
    iam = session.client("iam", config=config)

    if sts.meta.endpoint_url != (
        "https://sts.eu-north-1.amazonaws.com"
    ):
        raise ResponderError("unexpected_sts_endpoint")

    if iam.meta.endpoint_url != (
        "https://iam.amazonaws.com"
    ):
        raise ResponderError("unexpected_iam_endpoint")

    identity = sts.get_caller_identity()

    if identity["Account"] != ACCOUNT_ID:
        raise ResponderError("execution_account_mismatch")

    if identity["Arn"] != VALIDATOR_ARN:
        raise ResponderError("execution_identity_mismatch")

    responder = CloudSOARResponder(
        iam_client=iam,
        expected_account_id=ACCOUNT_ID,
        protected_principals=[VALIDATOR_ARN],
        revoke_chain_roles=False,
    )

    if not with_cloudtrail:
        return responder

    cloudtrail = session.client(
        "cloudtrail",
        region_name=CLOUDTRAIL_REGION,
        config=config,
    )

    if cloudtrail.meta.endpoint_url != CLOUDTRAIL_ENDPOINT:
        raise ResponderError("unexpected_cloudtrail_endpoint")

    if cloudtrail.meta.region_name != CLOUDTRAIL_REGION:
        raise ResponderError("unexpected_cloudtrail_region")

    return responder, cloudtrail, iam


def prepare_restricted_approval(event_id, store):
    """Prepare a durable approval candidate without AWS mutations."""

    from soar.approval_store import ApprovalStore
    from soar.dry_run_approval import build_approval

    if not isinstance(store, ApprovalStore):
        raise ResponderError("approval_store_required")

    responder, cloudtrail, iam = build_responder(
        with_cloudtrail=True
    )

    alert = verify_cloudtrail_event(
        cloudtrail=cloudtrail,
        iam=iam,
        event_id=event_id,
        expected_account=ACCOUNT_ID,
        expected_target=TARGET_ARN,
    )

    validate_scope(alert)

    if (
        alert.get("api_call_outcome") != "ATTEMPTED"
        or alert.get("error_code") != "AccessDenied"
    ):
        raise ResponderError(
            "approval_event_outside_scope"
        )

    if responder.revoke_chain_roles:
        raise ResponderError(
            "chain_role_execution_forbidden"
        )

    identity = revalidate_target_identity(iam, alert)

    plan = responder.plan(alert)

    if plan["target"]["arn"] != TARGET_ARN:
        raise ResponderError("resolved_target_mismatch")

    snapshot = responder._snapshot_principal_state(
        plan["target"]
    )

    if revalidate_target_identity(iam, alert) != identity:
        raise ResponderError("approval_identity_changed")

    approval = build_approval(
        alert, plan, snapshot
    )

    digest = store.save(approval)

    return {
        "status": "APPROVAL_PREPARED",
        "event_id": event_id,
        "plan": plan,
        "approval": approval,
        "approval_sha256": digest,
        "operator_confirmation_required": True,
        "mutations_performed": False,
    }


def require_operator_authorization(
    store,
    confirmation_digest,
    confirmed_target,
):
    """Require explicit confirmation of a persisted approval."""

    from soar.approval_store import ApprovalStore

    if not isinstance(store, ApprovalStore):
        raise ResponderError("approval_store_required")

    if confirmed_target != TARGET_ARN:
        raise ResponderError(
            "operator_target_confirmation_mismatch"
        )

    if confirmation_digest is None:
        raise ResponderError(
            "operator_confirmation_required"
        )

    approval = store.load(confirmation_digest)

    if approval.get("account_id") != ACCOUNT_ID:
        raise ResponderError(
            "operator_approval_account_mismatch"
        )

    if approval.get("target_arn") != TARGET_ARN:
        raise ResponderError(
            "operator_approval_target_mismatch"
        )

    return approval


def _execute_restricted_event(
    event_id,
    ledger,
    *,
    approval_store,
    confirmation_digest,
    confirmed_target,
):
    """Internal execution controller; not exposed through the CLI."""

    from soar.execution_ledger import ExecutionLedger

    if not isinstance(ledger, ExecutionLedger):
        raise ResponderError("execution_ledger_required")

    responder, cloudtrail, iam = build_responder(
        with_cloudtrail=True
    )

    alert = verify_cloudtrail_event(
        cloudtrail=cloudtrail,
        iam=iam,
        event_id=event_id,
        expected_account=ACCOUNT_ID,
        expected_target=TARGET_ARN,
    )

    validate_scope(alert)

    if (
        alert.get("api_call_outcome") != "ATTEMPTED"
        or alert.get("error_code") != "AccessDenied"
    ):
        raise ResponderError(
            "execution_outside_denied_attempt_scope"
        )

    if responder.revoke_chain_roles:
        raise ResponderError(
            "chain_role_execution_forbidden"
        )

    from soar.dry_run_approval import validate_approval
    from soar.execution_ledger import event_identity

    approval = require_operator_authorization(
        approval_store,
        confirmation_digest,
        confirmed_target,
    )

    existing = ledger.inspect(event_id)

    if existing is not None:
        _, fingerprint = event_identity(alert)

        if existing["fingerprint"] != fingerprint:
            raise ResponderError(
                "ledger_event_fingerprint_collision"
            )

        raise ResponderError("ledger_duplicate_execution")

    identity = revalidate_target_identity(iam, alert)

    plan = responder.plan(alert)

    if plan["target"]["arn"] != TARGET_ARN:
        raise ResponderError("resolved_target_mismatch")

    current_snapshot = responder._snapshot_principal_state(
        plan["target"]
    )

    validate_approval(
        approval,
        alert,
        plan,
        current_snapshot,
    )

    ledger.reserve(alert, exclusive=True)

    mutation_authorized = False

    def persist_before_mutation(snapshot):
        nonlocal mutation_authorized

        if (
            snapshot.get("version") != 1
            or snapshot.get("event_id") != event_id
            or snapshot.get("account_id") != ACCOUNT_ID
        ):
            raise ResponderError(
                "execution_snapshot_scope_mismatch"
            )

        principals = snapshot.get("principals")

        if (
            not isinstance(principals, list)
            or len(principals) != 1
        ):
            raise ResponderError(
                "execution_snapshot_principal_count_invalid"
            )

        target = principals[0]["principal"]

        if (
            target.get("type") != "user"
            or target.get("arn") != TARGET_ARN
            or target.get("name")
            != TARGET_ARN.rsplit("/", 1)[-1]
        ):
            raise ResponderError(
                "execution_snapshot_target_mismatch"
            )

        current_identity = revalidate_target_identity(
            iam, alert
        )

        if current_identity != identity:
            raise ResponderError(
                "execution_identity_changed"
            )

        current_approval = require_operator_authorization(
            approval_store,
            confirmation_digest,
            confirmed_target,
        )

        if current_approval != approval:
            raise ResponderError(
                "execution_approval_changed"
            )

        validate_approval(
            current_approval,
            alert,
            plan,
            principals[0],
        )

        principals[0]["immutable_identity"] = current_identity

        ledger.begin_execution(alert, snapshot)

        mutation_authorized = True

    try:
        result = responder.execute(
            alert,
            before_mutation=persist_before_mutation,
        )

    except Exception as exc:
        if not mutation_authorized:
            raise

        result = {
            "status": "QUARANTINE_UNCONFIRMED",
            "event_id": event_id,
            "reason": "execution_interrupted",
            "error_type": type(exc).__name__,
            "mutations_performed": None,
            "manual_reconciliation_required": True,
        }

    if not mutation_authorized:
        raise ResponderError(
            "mandatory_pre_mutation_guard_not_completed"
        )

    if (
        not isinstance(result, dict)
        or result.get("event_id") != event_id
    ):
        result = {
            "status": "QUARANTINE_UNCONFIRMED",
            "event_id": event_id,
            "reason": "execution_result_invalid",
            "mutations_performed": None,
            "manual_reconciliation_required": True,
        }

    if result.get("status") != "QUARANTINE_VERIFIED":
        result["status"] = "QUARANTINE_UNCONFIRMED"

        if result.get("mutations_performed") is not True:
            result["mutations_performed"] = None

        result["manual_reconciliation_required"] = True

    result["cloudtrail_record_sha256"] = alert[
        "cloudtrail_record_sha256"
    ]

    try:
        ledger.finish(alert, result)

    except Exception:
        return {
            "status": "QUARANTINE_UNCONFIRMED",
            "event_id": event_id,
            "reason": "execution_result_persistence_failed",
            "mutations_performed": None,
            "manual_reconciliation_required": True,
        }

    return result


def main():
    parser = argparse.ArgumentParser(
        description=__doc__
    )
    parser.add_argument(
        "--alert-file",
        required=True,
        type=Path,
    )
    args = parser.parse_args()

    try:
        alert = json.loads(
            args.alert_file.read_text(encoding="utf-8")
        )

        validate_scope(alert)
        responder, cloudtrail, iam = build_responder(
            with_cloudtrail=True
        )

        verified_alert = verify_cloudtrail_event(
            cloudtrail=cloudtrail,
            iam=iam,
            event_id=alert.get("event_id"),
            expected_account=ACCOUNT_ID,
            expected_target=TARGET_ARN,
        )

        validate_scope(verified_alert)

        result = responder.plan(verified_alert)

        if result["target"]["arn"] != TARGET_ARN:
            raise ResponderError("resolved_target_mismatch")

        result["provenance"] = {
            "verified": True,
            "cloudtrail_record_sha256": verified_alert[
                "cloudtrail_record_sha256"
            ],
            "source": "AWS CloudTrail LookupEvents",
            "event_id": verified_alert["event_id"],
            "event_source": verified_alert["event_source"],
            "event_name": verified_alert["event_name"],
            "api_call_outcome": verified_alert["api_call_outcome"],
            "error_code": verified_alert["error_code"],
            "caller_principal_id": verified_alert[
                "caller_principal_id"
            ],
        }

        print(json.dumps(result, indent=2))
        return 0

    except Exception as exc:
        print(json.dumps({
            "status": "REJECTED",
            "error_type": type(exc).__name__,
            "reason": (
                str(exc)
                if isinstance(exc, ResponderError)
                else "operation_failed"
            ),
            "mutations_performed": False,
        }))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
