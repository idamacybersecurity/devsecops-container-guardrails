from datetime import datetime, timezone

from detector.cloud_control_plane_detector import (
    CloudControlPlaneDetector,
    ParsedEvent,
)

ACCOUNT = "000000000000"
PRODUCTION = (
    f"arn:aws:iam::{ACCOUNT}:role/cloud-control-plane-defense-production"
)
CICD = f"arn:aws:iam::{ACCOUNT}:role/cloud-control-plane-defense-cicd"
ATTACKER = f"arn:aws:iam::{ACCOUNT}:role/unapproved-role"
USER = f"arn:aws:iam::{ACCOUNT}:user/test-developer"

POLICY = {PRODUCTION: [CICD]}


def make_assume_role_event(
    event_id,
    caller_arn,
    target_role,
    assumed_arn,
):
    return ParsedEvent(
        event_id=event_id,
        event_time=datetime.now(timezone.utc),
        event_source="sts.amazonaws.com",
        event_name="AssumeRole",
        account_id=ACCOUNT,
        caller_arn=caller_arn,
        caller_type=(
            "AssumedRole" if ":assumed-role/" in caller_arn else "IAMUser"
        ),
        request_parameters={"roleArn": target_role},
        response_elements={
            "assumedRoleUser": {"arn": assumed_arn}
        },
        raw_detail_type="CloudTrail",
    )


def suspicious_alerts(alerts):
    return [
        alert
        for alert in alerts
        if alert["detection_type"] == "suspicious_sensitive_role_assumption"
    ]


def test_approved_cicd_role_can_assume_production():
    detector = CloudControlPlaneDetector(
        sensitive_role_callers=POLICY
    )
    caller_session = (
        f"arn:aws:sts::{ACCOUNT}:assumed-role/"
        "cloud-control-plane-defense-cicd/approved-session"
    )
    event = make_assume_role_event(
        "approved-1",
        caller_session,
        PRODUCTION,
        f"arn:aws:sts::{ACCOUNT}:assumed-role/"
        "cloud-control-plane-defense-production/prod-session",
    )

    alerts = detector._track_assume_role(event)

    assert not suspicious_alerts(alerts)
    assert any(a["detection_type"] == "role_assumption" for a in alerts)


def test_unapproved_role_assumption_generates_high_alert():
    detector = CloudControlPlaneDetector(
        sensitive_role_callers=POLICY
    )
    caller_session = (
        f"arn:aws:sts::{ACCOUNT}:assumed-role/unapproved-role/attack-session"
    )
    event = make_assume_role_event(
        "unapproved-1",
        caller_session,
        PRODUCTION,
        f"arn:aws:sts::{ACCOUNT}:assumed-role/"
        "cloud-control-plane-defense-production/prod-session",
    )

    alerts = detector._track_assume_role(event)
    matches = suspicious_alerts(alerts)

    assert len(matches) == 1
    assert matches[0]["severity"] == "HIGH"
    assert matches[0]["metadata"]["requested_role"] == PRODUCTION
    assert matches[0]["metadata"]["caller_role_arn"] == ATTACKER


def test_role_chain_preserves_original_user_as_quarantine_target():
    detector = CloudControlPlaneDetector(
        sensitive_role_callers=POLICY
    )
    attacker_session = (
        f"arn:aws:sts::{ACCOUNT}:assumed-role/unapproved-role/attack-session"
    )

    first_event = make_assume_role_event(
        "chain-1",
        USER,
        ATTACKER,
        attacker_session,
    )
    detector._track_assume_role(first_event)

    second_event = make_assume_role_event(
        "chain-2",
        attacker_session,
        PRODUCTION,
        f"arn:aws:sts::{ACCOUNT}:assumed-role/"
        "cloud-control-plane-defense-production/prod-session",
    )
    alerts = detector._track_assume_role(second_event)
    matches = suspicious_alerts(alerts)

    assert len(matches) == 1
    assert matches[0]["originating_principal_arn"] == USER
    assert matches[0]["quarantine_principal_arn"] == USER


def test_invalid_sensitive_role_policy_is_rejected():
    try:
        CloudControlPlaneDetector(
            sensitive_role_callers={PRODUCTION: ["not-an-iam-role-arn"]}
        )
    except ValueError:
        pass
    else:
        raise AssertionError("Invalid caller ARN was accepted")


def test_ambiguous_session_cannot_be_quarantined():
    from soar.cloud_soar_responder import CloudSOARResponder, ResponderError
    import pytest

    detector = CloudControlPlaneDetector(sensitive_role_callers=POLICY)
    shared_session = (
        f"arn:aws:sts::{ACCOUNT}:assumed-role/"
        "unapproved-role/shared-session"
    )
    other_user = f"arn:aws:iam::{ACCOUNT}:user/second-developer"

    # Two different principals produce the same assumed-role session.
    detector._track_assume_role(
        make_assume_role_event("ambiguous-1", USER, ATTACKER, shared_session)
    )
    detector._track_assume_role(
        make_assume_role_event(
            "ambiguous-2", other_user, ATTACKER, shared_session
        )
    )

    alerts = detector._track_assume_role(
        make_assume_role_event(
            "ambiguous-3",
            shared_session,
            PRODUCTION,
            f"arn:aws:sts::{ACCOUNT}:assumed-role/"
            "cloud-control-plane-defense-production/prod-session",
        )
    )
    matches = suspicious_alerts(alerts)

    assert len(matches) == 1
    alert = matches[0]
    assert alert["metadata"]["attribution_ambiguous"] is True
    assert set(alert["metadata"]["candidate_principals"]) == {
        USER, other_user
    }
    assert alert["originating_principal_arn"] is None
    assert alert["quarantine_principal_arn"] is None

    responder = CloudSOARResponder.__new__(CloudSOARResponder)
    responder.account_id = ACCOUNT

    with pytest.raises(ResponderError, match="principal_attribution_not_safe"):
        responder._validate_alert(alert)


def test_expected_role_caller_is_not_flagged_as_unexpected():
    detector = CloudControlPlaneDetector(
        expected_role_callers=POLICY
    )
    caller_session = (
        f"arn:aws:sts::{ACCOUNT}:assumed-role/"
        "cloud-control-plane-defense-cicd/approved-session"
    )
    event = make_assume_role_event(
        "expected-baseline-1",
        caller_session,
        PRODUCTION,
        f"arn:aws:sts::{ACCOUNT}:assumed-role/"
        "cloud-control-plane-defense-production/prod-session",
    )

    alerts = detector._track_assume_role(event)

    assert not any(
        a["detection_type"] == "unexpected_cloud_role_assumption"
        for a in alerts
    )


def test_unexpected_role_caller_generates_high_alert():
    detector = CloudControlPlaneDetector(
        expected_role_callers=POLICY
    )
    caller_session = (
        f"arn:aws:sts::{ACCOUNT}:assumed-role/unapproved-role/attack-session"
    )
    event = make_assume_role_event(
        "unexpected-baseline-1",
        caller_session,
        PRODUCTION,
        f"arn:aws:sts::{ACCOUNT}:assumed-role/"
        "cloud-control-plane-defense-production/prod-session",
    )

    alerts = detector._track_assume_role(event)
    matches = [
        a for a in alerts
        if a["detection_type"] == "unexpected_cloud_role_assumption"
    ]

    assert len(matches) == 1
    assert matches[0]["severity"] == "HIGH"
    assert matches[0]["metadata"]["requested_role"] == PRODUCTION
    assert matches[0]["metadata"]["caller_role_arn"] == ATTACKER


def test_unexpected_role_assumption_preserves_originating_user():
    detector = CloudControlPlaneDetector(
        expected_role_callers=POLICY
    )
    attacker_session = (
        f"arn:aws:sts::{ACCOUNT}:assumed-role/unapproved-role/attack-session"
    )

    detector._track_assume_role(
        make_assume_role_event(
            "unexpected-origin-1", USER, ATTACKER, attacker_session
        )
    )
    alerts = detector._track_assume_role(
        make_assume_role_event(
            "unexpected-origin-2",
            attacker_session,
            PRODUCTION,
            f"arn:aws:sts::{ACCOUNT}:assumed-role/"
            "cloud-control-plane-defense-production/prod-session",
        )
    )
    matches = [
        a for a in alerts
        if a["detection_type"] == "unexpected_cloud_role_assumption"
    ]

    assert len(matches) == 1
    assert matches[0]["originating_principal_arn"] == USER
    assert matches[0]["quarantine_principal_arn"] == USER


def test_ambiguous_unexpected_role_assumption_fails_closed():
    detector = CloudControlPlaneDetector(
        expected_role_callers=POLICY
    )
    shared_session = (
        f"arn:aws:sts::{ACCOUNT}:assumed-role/"
        "unapproved-role/shared-session"
    )
    other_user = f"arn:aws:iam::{ACCOUNT}:user/second-developer"

    detector._track_assume_role(
        make_assume_role_event(
            "unexpected-ambiguous-1", USER, ATTACKER, shared_session
        )
    )
    detector._track_assume_role(
        make_assume_role_event(
            "unexpected-ambiguous-2",
            other_user,
            ATTACKER,
            shared_session,
        )
    )
    alerts = detector._track_assume_role(
        make_assume_role_event(
            "unexpected-ambiguous-3",
            shared_session,
            PRODUCTION,
            f"arn:aws:sts::{ACCOUNT}:assumed-role/"
            "cloud-control-plane-defense-production/prod-session",
        )
    )
    matches = [
        a for a in alerts
        if a["detection_type"] == "unexpected_cloud_role_assumption"
    ]

    assert len(matches) == 1
    assert matches[0]["originating_principal_arn"] is None
    assert matches[0]["quarantine_principal_arn"] is None
    assert matches[0]["metadata"]["attribution_ambiguous"] is True
    assert set(matches[0]["metadata"]["candidate_principals"]) == {
        USER, other_user
    }
