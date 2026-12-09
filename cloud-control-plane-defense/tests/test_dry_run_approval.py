"""Phase 4 dry-run approval binding and expiration tests."""

import copy
from datetime import datetime, timedelta, timezone

import pytest

from soar.cloud_soar_responder import ResponderError
from soar.dry_run_approval import (
    APPROVAL_TTL,
    build_approval,
    validate_approval,
)


NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)

EVENT_ID = "12345678-1234-4234-8234-123456789abc"
ACCOUNT_ID = "610287664222"

TARGET_ARN = (
    f"arn:aws:iam::{ACCOUNT_ID}:user/phase4-test-target"
)


def make_inputs():
    target = {
        "type": "user",
        "name": "phase4-test-target",
        "arn": TARGET_ARN,
    }

    alert = {
        "event_id": EVENT_ID,
        "account_id": ACCOUNT_ID,
        "caller_arn": TARGET_ARN,
        "originating_principal_arn": TARGET_ARN,
        "quarantine_principal_arn": TARGET_ARN,
        "caller_principal_id": "AIDAEXAMPLEPHASE4TEST1",
        "cloudtrail_record_sha256": "a" * 64,
        "detection_type": "iam_privilege_escalation",
        "severity": "HIGH",
        "api_call_outcome": "ATTEMPTED",
        "error_code": "AccessDenied",
    }

    plan = {
        "status": "DRY_RUN",
        "event_id": EVENT_ID,
        "target": copy.deepcopy(target),
        "mutations_performed": False,
        "active_access_keys_discovered": 1,
        "planned_actions": [
            "attach_explicit_deny_all",
            "revoke_pre_cutoff_temporary_sessions",
            "deactivate_all_active_access_keys",
        ],
        "planned_chain_role_revocations": [],
    }

    snapshot = {
        "principal": copy.deepcopy(target),
        "policies": {
            "CCPDQuarantineDenyAll": {
                "existed": False,
                "document": None,
            },
            "AWSRevokeOlderSessions": {
                "existed": False,
                "document": None,
            },
        },
        "access_keys": [{
            "access_key_id": "AKIATEST000000000001",
            "status": "Active",
        }],
    }

    return alert, plan, snapshot


def test_valid_approval():
    inputs = make_inputs()
    approval = build_approval(*inputs, now=NOW)

    assert validate_approval(
        approval, *inputs, now=NOW
    ) is True


def test_approval_valid_before_expiration():
    inputs = make_inputs()
    approval = build_approval(*inputs, now=NOW)

    assert validate_approval(
        approval,
        *inputs,
        now=NOW + APPROVAL_TTL - timedelta(seconds=1),
    ) is True


@pytest.mark.parametrize("offset", [
    timedelta(minutes=10),
    timedelta(minutes=11),
    timedelta(hours=1),
])
def test_expired_approval_rejected(offset):
    inputs = make_inputs()
    approval = build_approval(*inputs, now=NOW)

    with pytest.raises(
        ResponderError, match="approval_expired"
    ):
        validate_approval(
            approval, *inputs, now=NOW + offset
        )


def test_future_approval_rejected():
    inputs = make_inputs()
    approval = build_approval(*inputs, now=NOW)

    with pytest.raises(
        ResponderError, match="approval_issued_in_future"
    ):
        validate_approval(
            approval,
            *inputs,
            now=NOW - timedelta(seconds=1),
        )


def test_extended_expiration_rejected():
    inputs = make_inputs()
    approval = build_approval(*inputs, now=NOW)

    approval["expires_at"] = (
        NOW + timedelta(hours=1)
    ).isoformat()

    with pytest.raises(
        ResponderError, match="approval_expiration_invalid"
    ):
        validate_approval(approval, *inputs, now=NOW)


@pytest.mark.parametrize("field", [
    "event_id",
    "event_fingerprint",
    "cloudtrail_record_sha256",
    "account_id",
    "target_arn",
    "caller_principal_id",
    "containment_state_sha256",
    "plan_sha256",
])
def test_modified_approval_rejected(field):
    inputs = make_inputs()
    approval = build_approval(*inputs, now=NOW)

    approval[field] = "modified"

    with pytest.raises(
        ResponderError, match="approval_binding_mismatch"
    ):
        validate_approval(approval, *inputs, now=NOW)


@pytest.mark.parametrize("change", [
    "record_hash",
    "principal_id",
    "key_identity",
    "key_status",
    "policy_document",
    "plan_metadata",
])
def test_changed_state_rejected(change):
    alert, plan, snapshot = make_inputs()

    approval = build_approval(
        alert, plan, snapshot, now=NOW
    )

    if change == "record_hash":
        alert["cloudtrail_record_sha256"] = "b" * 64

    elif change == "principal_id":
        alert["caller_principal_id"] = "REPLACED"

    elif change == "key_identity":
        snapshot["access_keys"][0]["access_key_id"] = (
            "AKIATEST000000000002"
        )

    elif change == "key_status":
        snapshot["access_keys"][0]["status"] = "Inactive"

    elif change == "policy_document":
        snapshot["policies"]["CCPDQuarantineDenyAll"] = {
            "existed": True,
            "document": {"Statement": []},
        }

    elif change == "plan_metadata":
        plan["additional_metadata"] = "changed"

    with pytest.raises(ResponderError):
        validate_approval(
            approval, alert, plan, snapshot, now=NOW
        )


@pytest.mark.parametrize("change", [
    "not_dry_run",
    "mutations_performed",
    "wrong_event",
    "successful_event",
    "wrong_error",
    "invalid_record_hash",
    "missing_principal_id",
    "wrong_origin",
    "wrong_target",
    "wrong_policy_names",
    "wrong_key_count",
    "wrong_actions",
    "chain_roles",
])
def test_invalid_approval_candidate_rejected(change):
    alert, plan, snapshot = make_inputs()

    if change == "not_dry_run":
        plan["status"] = "EXECUTE"

    elif change == "mutations_performed":
        plan["mutations_performed"] = True

    elif change == "wrong_event":
        plan["event_id"] = "wrong-event"

    elif change == "successful_event":
        alert["api_call_outcome"] = "SUCCEEDED"

    elif change == "wrong_error":
        alert["error_code"] = "OtherError"

    elif change == "invalid_record_hash":
        alert["cloudtrail_record_sha256"] = "invalid"

    elif change == "missing_principal_id":
        alert.pop("caller_principal_id")

    elif change == "wrong_origin":
        alert["originating_principal_arn"] = "wrong"

    elif change == "wrong_target":
        snapshot["principal"]["name"] = "wrong"

    elif change == "wrong_policy_names":
        snapshot["policies"]["UnexpectedPolicy"] = (
            snapshot["policies"].pop("AWSRevokeOlderSessions")
        )

    elif change == "wrong_key_count":
        plan["active_access_keys_discovered"] = 2

    elif change == "wrong_actions":
        plan["planned_actions"] = ["unexpected_action"]

    elif change == "chain_roles":
        plan["planned_chain_role_revocations"] = [
            "unexpected-role"
        ]

    with pytest.raises(ResponderError):
        build_approval(alert, plan, snapshot, now=NOW)


@pytest.mark.parametrize("invalid", [
    None,
    [],
    "",
    123,
])
def test_invalid_approval_record_rejected(invalid):
    inputs = make_inputs()

    with pytest.raises(
        ResponderError, match="approval_record_invalid"
    ):
        validate_approval(invalid, *inputs, now=NOW)


def test_invalid_version_rejected():
    inputs = make_inputs()
    approval = build_approval(*inputs, now=NOW)
    approval["version"] = 999

    with pytest.raises(
        ResponderError, match="approval_version_invalid"
    ):
        validate_approval(approval, *inputs, now=NOW)


def test_naive_timestamp_rejected():
    inputs = make_inputs()

    with pytest.raises(
        ResponderError, match="approval_time_invalid"
    ):
        build_approval(
            *inputs, now=NOW.replace(tzinfo=None)
        )


def test_inputs_not_mutated():
    inputs = make_inputs()
    original = copy.deepcopy(inputs)

    approval = build_approval(*inputs, now=NOW)
    validate_approval(approval, *inputs, now=NOW)

    assert inputs == original
