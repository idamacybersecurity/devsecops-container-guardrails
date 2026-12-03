import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from detector.cloud_control_plane_detector import CloudControlPlaneDetector

ROOT_ARN = "arn:aws:iam::000000000000:root"
USER_ARN = "arn:aws:iam::000000000000:user/phase3-operator"
DEVELOPER_ROLE = (
    "arn:aws:iam::000000000000:role/"
    "cloud-control-plane-defense-developer"
)
CICD_ROLE = (
    "arn:aws:iam::000000000000:role/"
    "cloud-control-plane-defense-cicd"
)
PRODUCTION_ROLE = (
    "arn:aws:iam::000000000000:role/"
    "cloud-control-plane-defense-production"
)


def load_watcher():
    path = ROOT / "scripts/auto_soar_watcher.py"
    spec = importlib.util.spec_from_file_location(
        "phase3_matrix_watcher", path
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


watcher = load_watcher()


def make_event(
    event_id,
    event_name,
    event_source,
    timestamp="2026-12-02T10:00:00Z",
    caller_arn=ROOT_ARN,
    caller_type="Root",
    request=None,
    response=None,
    error_code=None,
):
    return {
        "version": "0",
        "id": f"phase3-envelope-{event_id}",
        "detail-type": "AWS API Call via CloudTrail",
        "source": f"aws.{event_source.split('.')[0]}",
        "account": "000000000000",
        "time": timestamp,
        "region": "eu-north-1",
        "resources": [],
        "detail": {
            "eventID": event_id,
            "eventTime": timestamp,
            "eventSource": event_source,
            "eventName": event_name,
            "recipientAccountId": "000000000000",
            "userIdentity": {
                "type": caller_type,
                "arn": caller_arn,
                "accountId": "000000000000",
            },
            "requestParameters": request or {},
            "responseElements": response or {},
            **({"errorCode": error_code} if error_code else {}),
        },
    }


def actionable(alert):
    return watcher.actionable(alert)


def test_t1098_003_additional_cloud_roles():
    detector = CloudControlPlaneDetector()
    alerts = detector.process_event(make_event(
        "p3-1098-003",
        "AttachRolePolicy",
        "iam.amazonaws.com",
        caller_arn=USER_ARN, caller_type="IAMUser",
        request={"roleName": "target-role",
                 "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
    ))

    assert len(alerts) == 1
    assert alerts[0]["detection_type"] == "iam_privilege_escalation"
    assert alerts[0]["severity"] == "HIGH"
    assert actionable(alerts[0]) is True


def test_t1548_005_temporary_elevated_cloud_access_chain():
    detector = CloudControlPlaneDetector()

    developer_session = (
        "arn:aws:sts::000000000000:assumed-role/"
        "cloud-control-plane-defense-developer/p3-developer"
    )
    cicd_session = (
        "arn:aws:sts::000000000000:assumed-role/"
        "cloud-control-plane-defense-cicd/p3-cicd"
    )
    production_session = (
        "arn:aws:sts::000000000000:assumed-role/"
        "cloud-control-plane-defense-production/p3-production"
    )

    events = [
        make_event(
            "p3-t1548-1", "AssumeRole", "sts.amazonaws.com",
            caller_arn=USER_ARN, caller_type="IAMUser",
            request={"roleArn": DEVELOPER_ROLE},
            response={"assumedRoleUser": {"arn": developer_session}},
        ),
        make_event(
            "p3-t1548-2", "AssumeRole", "sts.amazonaws.com",
            timestamp="2026-12-02T10:00:01Z",
            caller_arn=developer_session, caller_type="AssumedRole",
            request={"roleArn": CICD_ROLE},
            response={"assumedRoleUser": {"arn": cicd_session}},
        ),
        make_event(
            "p3-t1548-3", "AssumeRole", "sts.amazonaws.com",
            timestamp="2026-12-02T10:00:02Z",
            caller_arn=cicd_session, caller_type="AssumedRole",
            request={"roleArn": PRODUCTION_ROLE},
            response={"assumedRoleUser": {"arn": production_session}},
        ),
    ]

    observed = []
    for event in events:
        observed.extend(detector.process_event(event))

    info = [a for a in observed if a["detection_type"] == "role_assumption"]
    chain = [a for a in observed if a["detection_type"] == "privileged_role_chain"]

    assert len(info) == 3
    assert len(chain) == 1
    assert chain[0]["severity"] == "HIGH"
    assert actionable(chain[0]) is True


def test_t1078_004_valid_cloud_account_is_telemetry_only():
    detector = CloudControlPlaneDetector()
    session = (
        "arn:aws:sts::000000000000:assumed-role/"
        "ordinary-role/p3-valid-account"
    )

    alerts = detector.process_event(make_event(
        "p3-t1078-004",
        "AssumeRole",
        "sts.amazonaws.com",
        caller_arn=USER_ARN,
        caller_type="IAMUser",
        request={"roleArn": (
            "arn:aws:iam::000000000000:role/ordinary-role"
        )},
        response={"assumedRoleUser": {"arn": session}},
    ))

    assert len(alerts) == 1
    assert alerts[0]["detection_type"] == "role_assumption"
    assert alerts[0]["severity"] == "INFO"
    assert actionable(alerts[0]) is False


def test_t1685_002_disable_cloud_logging():
    detector = CloudControlPlaneDetector()
    alerts = detector.process_event(make_event(
        "p3-t1685-002", "StopLogging", "cloudtrail.amazonaws.com",
        caller_arn=USER_ARN, caller_type="IAMUser",
        request={"name": "organization-trail"},
    ))

    assert len(alerts) == 1
    assert alerts[0]["detection_type"] == "defense_evasion"
    assert alerts[0]["severity"] == "CRITICAL"
    assert actionable(alerts[0]) is True


@pytest.mark.parametrize(("technique", "event_name", "event_source", "request_params"), [
    ("T1686.001", "AuthorizeSecurityGroupIngress",
     "ec2.amazonaws.com", {"groupId": "sg-phase3", "ipPermissions": []}),
    ("T1578.003", "TerminateInstances",
     "ec2.amazonaws.com", {"instancesSet": {"items": [{"instanceId": "i-phase3"}]}}),
    ("T1136.003", "CreateUser",
     "iam.amazonaws.com", {"userName": "phase3-persistence-user"}),
    ("T1098.004", "SendSSHPublicKey",
     "ec2-instance-connect.amazonaws.com",
     {
         "instanceId": "i-0123456789abcdef0",
         "osUser": "ec2-user",
         "SSHKey": {"publicKey": "ssh-ed25519 AAAAphase3fixture"},
     }),
])
def test_cloudtrail_techniques_without_current_detector_coverage(
    technique, event_name, event_source, request_params
):
    detector = CloudControlPlaneDetector()
    alerts = detector.process_event(make_event(
        f"p3-{technique.replace('.', '-')}",
        event_name,
        event_source,
        caller_arn=USER_ARN,
        caller_type="IAMUser",
        request=request_params,
    ))

    assert alerts == []


def test_t1555_006_cloud_secrets_enumeration():
    detector = CloudControlPlaneDetector()
    alerts = []

    for index, secret_id in enumerate(
        ("phase3-secret-a", "phase3-secret-b", "phase3-secret-c")
    ):
        alerts.extend(detector.process_event(make_event(
            f"p3-t1555-{index}",
            "GetSecretValue",
            "secretsmanager.amazonaws.com",
            timestamp=f"2026-12-02T10:00:0{index}Z",
            caller_arn=USER_ARN,
            caller_type="IAMUser",
            request={"secretId": secret_id},
        )))

    matches = [
        alert for alert in alerts
        if alert["detection_type"] == "secret_enumeration_burst"
    ]
    assert len(matches) == 1
    assert matches[0]["severity"] == "HIGH"
    assert actionable(matches[0]) is True


def test_t1110_003_password_spraying_cloudtrail_probe_is_not_detected():
    detector = CloudControlPlaneDetector()
    alerts = []

    for index in range(3):
        alerts.extend(detector.process_event(make_event(
            f"p3-t1110-{index}",
            "ConsoleLogin",
            "signin.amazonaws.com",
            timestamp=f"2026-12-02T10:01:0{index}Z",
            caller_arn=(
                f"arn:aws:iam::000000000000:user/spray-target-{index}"
            ),
            caller_type="IAMUser",
            response={"ConsoleLogin": "Failure"},
            error_code="Failed authentication",
        )))

    assert alerts == []


def test_t1552_001_s3_credential_file_retrieval_probe_is_not_detected():
    detector = CloudControlPlaneDetector()
    alerts = detector.process_event(make_event(
        "p3-t1552-001",
        "GetObject",
        "s3.amazonaws.com",
        caller_arn=USER_ARN,
        caller_type="IAMUser",
        request={
            "bucketName": "phase3-fixture-bucket",
            "key": "incident-simulation/config/.env",
        },
    ))

    assert alerts == []


def test_t1098_001_additional_cloud_credentials():
    detector = CloudControlPlaneDetector()
    alerts = detector.process_event(make_event(
        "p3-t1098-001",
        "CreateAccessKey",
        "iam.amazonaws.com",
        caller_arn=USER_ARN, caller_type="IAMUser",
        request={"userName": "other-user"},
    ))

    assert len(alerts) == 1
    assert alerts[0]["detection_type"] == "iam_privilege_escalation"
    assert alerts[0]["severity"] == "HIGH"
    assert actionable(alerts[0]) is True


FIXTURE_PATH = (
    ROOT / "evidence/phase3/deliverable-1/fixtures/"
    "adversary-matrix-fixtures.json"
)
FIXTURE_SCENARIOS = json.loads(FIXTURE_PATH.read_text())["scenarios"]


@pytest.mark.parametrize(
    "scenario",
    FIXTURE_SCENARIOS,
    ids=lambda scenario: scenario["technique"],
)
def test_replayable_adversary_matrix_fixture(scenario):
    detector = CloudControlPlaneDetector()
    observed = []

    for fixture_event in scenario["events"]:
        observed.extend(detector.process_event(fixture_event))

    actual_counts = {}
    for alert in observed:
        detection_type = alert["detection_type"]
        actual_counts[detection_type] = actual_counts.get(detection_type, 0) + 1

    assert actual_counts == scenario["expected_alert_counts"]

    actual_watcher_eligibility = any(actionable(alert) for alert in observed)
    assert actual_watcher_eligibility is scenario["watcher_eligible"]
