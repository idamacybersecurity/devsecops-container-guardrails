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


def test_t1686_001_security_group_ingress_is_detected_without_quarantine():
    detector = CloudControlPlaneDetector()
    alerts = detector.process_event(make_event(
        "p3-t1686-authorize-ingress",
        "AuthorizeSecurityGroupIngress",
        "ec2.amazonaws.com",
        caller_arn=USER_ARN,
        caller_type="IAMUser",
        request={
            "groupId": "sg-phase3-test",
            "ipPermissions": [{
                "ipProtocol": "tcp",
                "fromPort": 22,
                "toPort": 22,
                "ipRanges": [{"cidrIp": "0.0.0.0/0"}],
            }],
        },
    ))

    assert len(alerts) == 1
    assert alerts[0]["detection_type"] == "cloud_firewall_public_ingress"
    assert alerts[0]["severity"] == "HIGH"
    assert alerts[0]["api_call_outcome"] == "SUCCEEDED"
    assert actionable(alerts[0]) is False


def test_t1686_001_failed_security_group_ingress_is_detected_as_attempt():
    detector = CloudControlPlaneDetector()
    alerts = detector.process_event(make_event(
        "p3-t1686-authorize-ingress-denied",
        "AuthorizeSecurityGroupIngress",
        "ec2.amazonaws.com",
        caller_arn=USER_ARN,
        caller_type="IAMUser",
        request={
            "groupId": "sg-phase3-test",
            "ipPermissions": [{
                "ipProtocol": "tcp",
                "fromPort": 22,
                "toPort": 22,
                "ipRanges": [{"cidrIp": "0.0.0.0/0"}],
            }],
        },
        error_code="AccessDenied",
    ))

    assert len(alerts) == 1
    assert alerts[0]["detection_type"] == "cloud_firewall_modification"
    assert alerts[0]["api_call_outcome"] == "ATTEMPTED"
    assert actionable(alerts[0]) is False


def test_t1686_001_wrong_event_source_does_not_trigger_firewall_alert():
    detector = CloudControlPlaneDetector()
    alerts = detector.process_event(make_event(
        "p3-t1686-wrong-source",
        "AuthorizeSecurityGroupIngress",
        "iam.amazonaws.com",
        caller_arn=USER_ARN,
        caller_type="IAMUser",
    ))

    assert alerts == []


def test_t1136_003_iam_user_creation_is_detected_without_quarantine():
    detector = CloudControlPlaneDetector()
    alerts = detector.process_event(make_event(
        "p3-t1136-create-user",
        "CreateUser",
        "iam.amazonaws.com",
        caller_arn=USER_ARN,
        caller_type="IAMUser",
        request={"userName": "phase3-persistence-user"},
        response={"user": {
            "userName": "phase3-persistence-user",
            "arn": "arn:aws:iam::000000000000:user/phase3-persistence-user",
            "userId": "AIDAEXAMPLEPHASE3",
        }},
    ))

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["detection_type"] == "iam_account_creation"
    assert alert["severity"] == "MEDIUM"
    assert alert["api_call_outcome"] == "SUCCEEDED"
    assert alert["metadata"]["requested_username"] == "phase3-persistence-user"
    assert alert["metadata"]["created_username"] == "phase3-persistence-user"
    assert alert["metadata"]["created_user_arn"] == (
        "arn:aws:iam::000000000000:user/phase3-persistence-user"
    )
    assert alert["metadata"]["created_user_id"] == "AIDAEXAMPLEPHASE3"
    assert alert["metadata"]["containment_eligible"] is False
    assert actionable(alert) is False


def test_t1136_003_failed_iam_user_creation_is_recorded_as_attempt():
    detector = CloudControlPlaneDetector()
    alerts = detector.process_event(make_event(
        "p3-t1136-create-user-denied",
        "CreateUser",
        "iam.amazonaws.com",
        caller_arn=USER_ARN,
        caller_type="IAMUser",
        request={"userName": "phase3-denied-user"},
        error_code="AccessDenied",
    ))

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["detection_type"] == "iam_account_creation"
    assert alert["api_call_outcome"] == "ATTEMPTED"
    assert alert["metadata"]["requested_username"] == "phase3-denied-user"
    assert alert["metadata"]["containment_eligible"] is False
    assert "created_username" not in alert["metadata"]
    assert "created_user_arn" not in alert["metadata"]
    assert "created_user_id" not in alert["metadata"]
    assert actionable(alert) is False


def test_t1098_004_send_ssh_public_key_is_detected_without_quarantine():
    detector = CloudControlPlaneDetector()
    alerts = detector.process_event(make_event(
        "p3-T1098-004",
        "SendSSHPublicKey",
        "ec2-instance-connect.amazonaws.com",
        caller_arn=USER_ARN,
        caller_type="IAMUser",
        request={
            "instanceId": "i-0123456789abcdef0",
            "osUser": "ec2-user",
            "SSHKey": {"publicKey": "ssh-ed25519 AAAAphase3fixture"},
        },
    ))

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["detection_type"] == "ssh_public_key_delivery"
    assert alert["severity"] == "MEDIUM"
    assert alert["api_call_outcome"] == "SUCCEEDED"
    assert alert["metadata"]["instance_id"] == "i-0123456789abcdef0"
    assert alert["metadata"]["os_username"] == "ec2-user"
    assert alert["metadata"]["containment_eligible"] is False
    assert "AAAAphase3fixture" not in str(alert)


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


def _password_spray_event(
    event_id, username, timestamp, source_ip="198.51.100.25",
    account_id="000000000000", outcome="Failure",
):
    event = make_event(
        event_id,
        "ConsoleLogin",
        "signin.amazonaws.com",
        timestamp=timestamp,
        caller_arn="",
        caller_type="IAMUser",
        response={"ConsoleLogin": outcome},
    )
    detail = event["detail"]
    detail["sourceIPAddress"] = source_ip
    detail["userIdentity"]["userName"] = username
    detail["userIdentity"]["accountId"] = account_id
    detail["recipientAccountId"] = account_id
    event["account"] = account_id
    return event


def test_t1110_003_password_spraying_detects_three_distinct_targets():
    detector = CloudControlPlaneDetector()
    observed = []

    for index, username in enumerate(("target-a", "target-b", "target-c")):
        observed.extend(detector.process_event(_password_spray_event(
            f"p3-t1110-positive-{index}",
            username,
            f"2026-12-02T10:01:0{index}Z",
        )))

    matches = [a for a in observed if a["detection_type"] == "password_spraying"]
    assert len(matches) == 1
    alert = matches[0]
    assert alert["severity"] == "HIGH"
    assert alert["api_call_outcome"] == "ATTEMPTED"
    assert alert["metadata"]["containment_eligible"] is False
    assert alert["metadata"]["source_ip"] == "198.51.100.25"
    assert alert["metadata"]["distinct_target_count"] == 3
    assert alert["metadata"]["threshold"] == 3
    assert not any(
        username in json.dumps(alert)
        for username in ("target-a", "target-b", "target-c")
    )
    assert actionable(alert) is False


def test_t1110_003_repeated_username_does_not_trigger_spraying():
    detector = CloudControlPlaneDetector()
    observed = []
    for index in range(3):
        observed.extend(detector.process_event(_password_spray_event(
            f"p3-t1110-repeat-{index}",
            "same-target",
            f"2026-12-02T10:02:0{index}Z",
        )))
    assert not any(a["detection_type"] == "password_spraying" for a in observed)


def test_t1110_003_successful_console_logins_do_not_count():
    detector = CloudControlPlaneDetector()
    observed = []
    for index, username in enumerate(("target-a", "target-b", "target-c")):
        observed.extend(detector.process_event(_password_spray_event(
            f"p3-t1110-success-{index}",
            username,
            f"2026-12-02T10:03:0{index}Z",
            outcome="Success",
        )))
    assert not any(a["detection_type"] == "password_spraying" for a in observed)


@pytest.mark.parametrize(
    "username,source_ip",
    [
        ("HIDDEN_DUE_TO_SECURITY_REASONS", "198.51.100.25"),
        ("unknown", "198.51.100.25"),
        ("target-a", "not-an-ip"),
        ("target-a", ""),
    ],
)
def test_t1110_003_ignores_masked_usernames_and_invalid_ips(username, source_ip):
    detector = CloudControlPlaneDetector()
    observed = []
    for index in range(3):
        observed.extend(detector.process_event(_password_spray_event(
            f"p3-t1110-invalid-{index}",
            username if username != "target-a" else f"{username}-{index}",
            f"2026-12-02T10:04:0{index}Z",
            source_ip=source_ip,
        )))
    assert not any(a["detection_type"] == "password_spraying" for a in observed)


def test_t1110_003_does_not_combine_different_ips_or_accounts():
    detector = CloudControlPlaneDetector()
    events = [
        _password_spray_event("p3-isolate-1", "target-a", "2026-12-02T10:05:00Z"),
        _password_spray_event("p3-isolate-2", "target-b", "2026-12-02T10:05:01Z"),
        _password_spray_event(
            "p3-isolate-3", "target-c", "2026-12-02T10:05:02Z",
            source_ip="203.0.113.8",
        ),
        _password_spray_event(
            "p3-isolate-4", "target-d", "2026-12-02T10:05:03Z",
            account_id="111111111111",
        ),
    ]
    observed = []
    for event in events:
        observed.extend(detector.process_event(event))
    assert not any(a["detection_type"] == "password_spraying" for a in observed)

    observed.extend(detector.process_event(_password_spray_event(
        "p3-isolate-5", "target-e", "2026-12-02T10:05:04Z",
    )))
    matches = [a for a in observed if a["detection_type"] == "password_spraying"]
    assert len(matches) == 1


def test_t1110_003_honors_configured_threshold_and_window():
    detector = CloudControlPlaneDetector(
        password_spray_window_seconds=60,
        password_spray_threshold=4,
    )
    observed = []
    for index, username in enumerate(("a", "b", "c", "d")):
        observed.extend(detector.process_event(_password_spray_event(
            f"p3-t1110-config-{index}",
            username,
            f"2026-12-02T10:06:{index * 10:02d}Z",
        )))
    matches = [a for a in observed if a["detection_type"] == "password_spraying"]
    assert len(matches) == 1
    assert matches[0]["metadata"]["threshold"] == 4
    assert matches[0]["metadata"]["window_seconds"] == 60


@pytest.mark.parametrize(
    ("object_key", "expected_category"),
    [
        ("incident-simulation/config/.env", "environment_file"),
        ("incident-simulation/config/.env.production", "environment_file"),
        ("incident-simulation/credentials.json", "credential_store"),
        ("incident-simulation/id_ed25519", "private_key"),
        ("incident-simulation/secrets.yaml", "secrets_file"),
        ("incident-simulation/kubeconfig", "kubernetes_config"),
        ("incident-simulation/cluster.kubeconfig", "kubernetes_config"),
    ],
)
def test_t1552_001_credential_file_access_is_detected_without_exposing_key(
    object_key, expected_category
):
    detector = CloudControlPlaneDetector()
    alerts = detector.process_event(make_event(
        "p3-t1552-001",
        "GetObject",
        "s3.amazonaws.com",
        caller_arn=USER_ARN,
        caller_type="IAMUser",
        request={"bucketName": "phase3-fixture-bucket", "key": object_key},
    ))

    matches = [a for a in alerts if a["detection_type"] == "credential_file_access"]
    assert len(matches) == 1
    alert = matches[0]
    assert alert["severity"] == "HIGH"
    assert alert["api_call_outcome"] == "SUCCEEDED"
    assert alert["metadata"]["file_category"] == expected_category
    assert len(alert["metadata"]["object_key_sha256"]) == 64
    assert alert["metadata"]["containment_eligible"] is False
    assert object_key not in json.dumps(alert)
    assert watcher.actionable(alert) is False


@pytest.mark.parametrize(
    ("event_name", "event_source", "object_key", "error_code"),
    [
        ("GetObject", "s3.amazonaws.com", "reports/readme.txt", None),
        ("GetObject", "s3.amazonaws.com", "config/.env", "AccessDenied"),
        ("PutObject", "s3.amazonaws.com", "config/.env", None),
        ("GetObject", "ec2.amazonaws.com", "config/.env", None),
    ],
)
def test_t1552_001_ignores_nonmatching_or_failed_file_access(
    event_name, event_source, object_key, error_code
):
    detector = CloudControlPlaneDetector()
    alerts = detector.process_event(make_event(
        "p3-t1552-001-negative",
        event_name,
        event_source,
        caller_arn=USER_ARN,
        caller_type="IAMUser",
        request={"bucketName": "phase3-fixture-bucket", "key": object_key},
        error_code=error_code,
    ))
    assert not any(
        a["detection_type"] == "credential_file_access" for a in alerts
    )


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



def _credential_file_alerts(object_key, event_id="p3-t1552-001-extra"):
    detector = CloudControlPlaneDetector()
    alerts = detector.process_event(make_event(
        event_id,
        "GetObject",
        "s3.amazonaws.com",
        caller_arn=USER_ARN,
        caller_type="IAMUser",
        request={"bucketName": "phase3-fixture-bucket", "key": object_key},
    ))
    return [a for a in alerts if a["detection_type"] == "credential_file_access"]


@pytest.mark.parametrize(
    ("object_key", "expected_category"),
    [
        ("exports/credentials.csv", "access_key_export"),
        ("exports/accessKeys.csv", "access_key_export"),
        ("exports/alice_accessKeys.csv", "access_key_export"),
        ("exports/rootkey.csv", "access_key_export"),
        ("deploy/prod.env", "environment_file"),
        ("deploy/config.env", "environment_file"),
        ("infra/terraform.tfstate", "terraform_state_or_variables"),
        ("infra/terraform.tfstate.backup", "terraform_state_or_variables"),
        ("infra/terraform.tfvars", "terraform_state_or_variables"),
        ("infra/prod.tfvars.json", "terraform_state_or_variables"),
        ("home/user/.pgpass", "credential_store"),
        ("home/user/.netrc", "credential_store"),
        ("keys/id_rsa.pem", "private_key"),
        ("keys/id_ed25519.key", "private_key"),
        ("keys/service-account.json", "service_account_key"),
        ("keys/service_account.json", "service_account_key"),
    ],
)
def test_t1552_001_additional_credential_filenames_are_detected(
    object_key, expected_category
):
    matches = _credential_file_alerts(object_key)
    assert len(matches) == 1
    alert = matches[0]
    assert alert["severity"] == "HIGH"
    assert alert["metadata"]["file_category"] == expected_category
    assert alert["metadata"]["containment_eligible"] is False
    assert object_key not in json.dumps(alert)


@pytest.mark.parametrize(
    "object_key",
    [
        "docs/credentials-howto.md",
        "reports/accesskeys.txt",
        "src/environment.txt",
        "docs/terraform.md",
    ],
)
def test_t1552_001_similar_but_unrelated_filenames_are_ignored(object_key):
    assert _credential_file_alerts(object_key) == []


def test_t1552_001_literal_backslash_x00_text_does_not_evade_detection():
    # The four characters backslash, x, 0, 0 are ordinary key text, not a NUL byte.
    object_key = "x/a\\x00b/.env"
    assert len(_credential_file_alerts(object_key)) == 1


def test_t1552_001_real_nul_byte_in_key_is_ignored():
    object_key = "x/a\x00b/.env"
    assert _credential_file_alerts(object_key) == []



def _spray_alerts(detector, events):
    observed = []
    for event in events:
        observed.extend(detector.process_event(event))
    return [a for a in observed if a["detection_type"] == "password_spraying"]


def _flood_events(count):
    return [
        _password_spray_event(
            f"p3-flood-{i}", f"noise-{i}", "2026-12-02T10:00:02Z",
            source_ip=f"198.18.{i // 256}.{i % 256}",
        )
        for i in range(count)
    ]


@pytest.mark.parametrize(("limit", "flood"), [(50, 60), (None, 1001)])
def test_t1110_003_source_flood_does_not_evict_a_partially_correlated_source(
    limit, flood
):
    detector = (
        CloudControlPlaneDetector()
        if limit is None
        else CloudControlPlaneDetector(password_spray_max_sources=limit)
    )
    events = [
        _password_spray_event("p3-flood-a1", "user-a", "2026-12-02T10:00:00Z"),
        _password_spray_event("p3-flood-a2", "user-b", "2026-12-02T10:00:01Z"),
        *_flood_events(flood),
        _password_spray_event("p3-flood-a3", "user-c", "2026-12-02T10:00:03Z"),
    ]
    alerts = _spray_alerts(detector, events)
    assert len(alerts) == 1
    assert alerts[0]["metadata"]["source_ip"] == "198.51.100.25"


def test_t1110_003_expired_sources_are_evicted_before_live_ones():
    detector = CloudControlPlaneDetector(password_spray_max_sources=3)
    events = [
        _password_spray_event(
            f"p3-exp-{i}", f"user-{i}", "2026-12-02T10:00:00Z",
            source_ip=f"203.0.113.{i}",
        )
        for i in range(3)
    ]
    events.append(_password_spray_event(
        "p3-exp-new", "user-new", "2026-12-02T10:30:00Z",
        source_ip="203.0.113.99",
    ))
    _spray_alerts(detector, events)
    assert detector.password_spray_evictions == 0


def test_t1110_003_live_eviction_is_counted():
    detector = CloudControlPlaneDetector(password_spray_max_sources=2)
    events = [
        _password_spray_event(
            f"p3-live-{i}", f"user-{i}", "2026-12-02T10:00:00Z",
            source_ip=f"203.0.113.{i}",
        )
        for i in range(3)
    ]
    _spray_alerts(detector, events)
    assert detector.password_spray_evictions == 1


def test_t1110_003_ipv6_addresses_in_one_slash_64_are_correlated():
    detector = CloudControlPlaneDetector()
    events = [
        _password_spray_event(
            f"p3-v6-{i}", f"user-{i}", f"2026-12-02T10:00:0{i}Z",
            source_ip=f"2001:db8:abcd:12::{i + 1}",
        )
        for i in range(3)
    ]
    alerts = _spray_alerts(detector, events)
    assert len(alerts) == 1
    assert alerts[0]["metadata"]["source_network"] == "2001:db8:abcd:12::/64"
    assert alerts[0]["metadata"]["source_ip"] == "2001:db8:abcd:12::3"


def test_t1110_003_different_slash_64_prefixes_are_not_merged():
    detector = CloudControlPlaneDetector()
    events = [
        _password_spray_event(
            f"p3-v6n-{i}", f"user-{i}", f"2026-12-02T10:00:0{i}Z",
            source_ip=f"2001:db8:abcd:{i + 1}::1",
        )
        for i in range(3)
    ]
    assert _spray_alerts(detector, events) == []


def test_t1110_003_source_limit_must_be_positive():
    with pytest.raises(ValueError):
        CloudControlPlaneDetector(password_spray_max_sources=0)
