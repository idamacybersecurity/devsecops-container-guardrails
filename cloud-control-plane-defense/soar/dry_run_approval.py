"""Restricted Phase 4 dry-run approval records."""

import hashlib
import re

from datetime import datetime, timedelta, timezone

from soar.cloud_soar_responder import ResponderError
from soar.execution_ledger import canonical_json, event_identity
from soar.approval_state import containment_state_fingerprint


APPROVAL_VERSION = 1
APPROVAL_TTL = timedelta(minutes=10)


def _digest(value):
    return hashlib.sha256(
        canonical_json(value).encode("utf-8")
    ).hexdigest()


def _utc(value):
    if (
        not isinstance(value, datetime)
        or value.utcoffset() is None
    ):
        raise ResponderError("approval_time_invalid")

    return value.astimezone(timezone.utc)


def _parse_time(value):
    try:
        return _utc(datetime.fromisoformat(value))
    except (TypeError, ValueError) as exc:
        raise ResponderError("approval_time_invalid") from exc


def build_approval(alert, plan, snapshot, *, now=None):
    """Build an approval candidate from a verified dry-run."""

    event_id, fingerprint = event_identity(alert)

    if (
        not isinstance(plan, dict)
        or plan.get("status") != "DRY_RUN"
        or plan.get("mutations_performed") is not False
        or plan.get("event_id") != event_id
    ):
        raise ResponderError("approval_dry_run_invalid")

    record_hash = alert.get("cloudtrail_record_sha256")

    if (
        not isinstance(record_hash, str)
        or not re.fullmatch(r"[0-9a-f]{64}", record_hash)
    ):
        raise ResponderError("approval_provenance_invalid")

    if (
        alert.get("api_call_outcome") != "ATTEMPTED"
        or alert.get("error_code") != "AccessDenied"
    ):
        raise ResponderError("approval_event_outside_scope")

    principal_id = alert.get("caller_principal_id")

    if (
        not isinstance(principal_id, str)
        or not principal_id
        or principal_id != principal_id.strip()
    ):
        raise ResponderError("approval_principal_id_invalid")

    target = plan.get("target")

    if not isinstance(target, dict):
        raise ResponderError("approval_target_invalid")

    target_arn = target.get("arn")
    account_id = alert.get("account_id")

    if (
        not isinstance(account_id, str)
        or not re.fullmatch(r"\d{12}", account_id)
        or not isinstance(target_arn, str)
        or not target_arn.startswith(
            f"arn:aws:iam::{account_id}:user/"
        )
        or target.get("type") != "user"
        or any(
            alert.get(field) != target_arn
            for field in (
                "caller_arn",
                "originating_principal_arn",
                "quarantine_principal_arn",
            )
        )
    ):
        raise ResponderError("approval_target_mismatch")

    state_hash = containment_state_fingerprint(snapshot)

    if snapshot["principal"] != target:
        raise ResponderError("approval_snapshot_target_mismatch")

    if set(snapshot["policies"]) != {
        "CCPDQuarantineDenyAll",
        "AWSRevokeOlderSessions",
    }:
        raise ResponderError("approval_policy_names_invalid")

    active_keys = sum(
        key["status"] == "Active"
        for key in snapshot["access_keys"]
    )

    if (
        type(plan.get("active_access_keys_discovered")) is not int
        or plan["active_access_keys_discovered"] != active_keys
    ):
        raise ResponderError("approval_key_inventory_mismatch")

    expected_actions = [
        "attach_explicit_deny_all",
        "revoke_pre_cutoff_temporary_sessions",
    ]

    if active_keys:
        expected_actions.append(
            "deactivate_all_active_access_keys"
        )

    if (
        plan.get("planned_actions") != expected_actions
        or plan.get("planned_chain_role_revocations") != []
    ):
        raise ResponderError("approval_actions_invalid")

    issued = _utc(
        now if now is not None else datetime.now(timezone.utc)
    )

    return {
        "version": APPROVAL_VERSION,
        "event_id": event_id,
        "event_fingerprint": fingerprint,
        "cloudtrail_record_sha256": record_hash,
        "account_id": account_id,
        "target_arn": target_arn,
        "caller_principal_id": principal_id,
        "containment_state_sha256": state_hash,
        "plan_sha256": _digest(plan),
        "issued_at": issued.isoformat(),
        "expires_at": (issued + APPROVAL_TTL).isoformat(),
    }


def validate_approval(
    approval, alert, plan, snapshot, *, now=None
):
    """Reject expired or changed approval candidates."""

    if not isinstance(approval, dict):
        raise ResponderError("approval_record_invalid")

    if (
        type(approval.get("version")) is not int
        or approval["version"] != APPROVAL_VERSION
    ):
        raise ResponderError("approval_version_invalid")

    issued = _parse_time(approval.get("issued_at"))
    expires = _parse_time(approval.get("expires_at"))

    current = _utc(
        now if now is not None else datetime.now(timezone.utc)
    )

    if expires - issued != APPROVAL_TTL:
        raise ResponderError("approval_expiration_invalid")

    if current < issued:
        raise ResponderError("approval_issued_in_future")

    if current >= expires:
        raise ResponderError("approval_expired")

    expected = build_approval(
        alert, plan, snapshot, now=issued
    )

    if approval != expected:
        raise ResponderError("approval_binding_mismatch")

    return True
