"""Phase 4 restricted real AWS integration safety tests."""

import json
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from soar import real_aws_responder as real
from soar.cloud_soar_responder import ResponderError


EVENT_ID = "12345678-1234-4234-8234-123456789abc"
PRINCIPAL_ID = "AIDAEXAMPLEPHASE4TEST1"


def make_alert(**overrides):
    alert = {
        "event_id": EVENT_ID,
        "event_time": "2026-12-08T10:00:00Z",
        "event_source": "iam.amazonaws.com",
        "event_name": "PutUserPolicy",
        "account_id": real.ACCOUNT_ID,
        "caller_arn": real.TARGET_ARN,
        "originating_principal_arn": real.TARGET_ARN,
        "quarantine_principal_arn": real.TARGET_ARN,
        "caller_type_reported": "IAMUser",
        "detection_type": "iam_privilege_escalation",
        "severity": "HIGH",
        "description": "Phase 4 synthetic regression alert",
        "metadata": {},
    }
    alert.update(overrides)
    return alert


@pytest.fixture
def aws_clients(monkeypatch):
    sts = Mock()
    iam = Mock()
    cloudtrail = Mock()

    cloudtrail.meta = SimpleNamespace(
        endpoint_url=real.CLOUDTRAIL_ENDPOINT,
        region_name=real.CLOUDTRAIL_REGION,
    )

    cloudtrail.lookup_events.return_value = {
        "Events": [{
            "EventId": EVENT_ID,
            "CloudTrailEvent": json.dumps(
                make_cloudtrail_event()
            ),
        }]
    }

    sts.meta = SimpleNamespace(
        endpoint_url="https://sts.eu-north-1.amazonaws.com"
    )
    iam.meta = SimpleNamespace(
        endpoint_url="https://iam.amazonaws.com"
    )

    sts.get_caller_identity.return_value = {
        "Account": real.ACCOUNT_ID,
        "Arn": real.VALIDATOR_ARN,
    }

    iam.get_user.return_value = {
        "User": {
            "UserName": "phase4-test-target",
            "Arn": real.TARGET_ARN,
            "Path": "/",
            "UserId": PRINCIPAL_ID,
        }
    }

    iam.list_access_keys.return_value = {
        "AccessKeyMetadata": []
    }

    session = Mock()
    def client(service, **kwargs):
        return {
            "sts": sts,
            "iam": iam,
            "cloudtrail": cloudtrail,
        }[service]

    session.cloudtrail_mock = cloudtrail

    session.client.side_effect = client

    factory = Mock(return_value=session)
    monkeypatch.setattr(real.boto3, "Session", factory)

    return sts, iam, session, factory


def test_valid_scope():
    real.validate_scope(make_alert())


def test_invalid_alert():
    with pytest.raises(ResponderError):
        real.validate_scope(None)


def test_wrong_account_rejected():
    with pytest.raises(ResponderError, match="account_mismatch"):
        real.validate_scope(
            make_alert(account_id="999999999999")
        )


def test_unsupported_detection_rejected():
    with pytest.raises(
        ResponderError,
        match="detection_outside_phase4_scope",
    ):
        real.validate_scope(
            make_alert(detection_type="defense_evasion")
        )


@pytest.mark.parametrize("field", [
    "caller_arn",
    "originating_principal_arn",
    "quarantine_principal_arn",
])
@pytest.mark.parametrize("principal", [
    real.VALIDATOR_ARN,
    f"arn:aws:iam::{real.ACCOUNT_ID}:root",
    f"arn:aws:iam::{real.ACCOUNT_ID}:user/unapproved-user",
    "arn:aws:iam::999999999999:user/foreign-user",
    None,
])
def test_unauthorized_principals_rejected(field, principal):
    with pytest.raises(
        ResponderError,
        match="principal_outside_phase4_scope",
    ):
        real.validate_scope(
            make_alert(**{field: principal})
        )


def test_wrong_execution_account(aws_clients):
    sts, iam, _, _ = aws_clients
    sts.get_caller_identity.return_value["Account"] = (
        "999999999999"
    )

    with pytest.raises(
        ResponderError,
        match="execution_account_mismatch",
    ):
        real.build_responder()

    assert iam.mock_calls == []


def test_wrong_execution_identity(aws_clients):
    sts, iam, _, _ = aws_clients
    sts.get_caller_identity.return_value["Arn"] = (
        real.TARGET_ARN
    )

    with pytest.raises(
        ResponderError,
        match="execution_identity_mismatch",
    ):
        real.build_responder()

    assert iam.mock_calls == []


@pytest.mark.parametrize("service", ["sts", "iam"])
def test_unexpected_endpoint_rejected(aws_clients, service):
    sts, iam, _, _ = aws_clients

    client = {"sts": sts, "iam": iam}[service]
    client.meta.endpoint_url = "http://127.0.0.1:4566"

    with pytest.raises(
        ResponderError,
        match=f"unexpected_{service}_endpoint",
    ):
        real.build_responder()

    sts.get_caller_identity.assert_not_called()
    assert iam.mock_calls == []


def test_responder_configuration(aws_clients):
    _, _, session, factory = aws_clients
    responder = real.build_responder()

    factory.assert_called_once_with(
        profile_name=real.PROFILE,
        region_name=real.REGION,
    )

    for call in session.client.call_args_list:
        assert (
            call.kwargs["config"]
            .ignore_configured_endpoint_urls is True
        )

    assert responder.account_id == real.ACCOUNT_ID
    assert real.VALIDATOR_ARN in responder.protected_principals
    assert responder.revoke_chain_roles is False


def test_dry_run_has_no_mutations(aws_clients):
    _, iam, _, _ = aws_clients

    alert = make_alert()
    real.validate_scope(alert)

    responder = real.build_responder()
    result = responder.plan(alert)

    assert result["status"] == "DRY_RUN"
    assert result["target"]["arn"] == real.TARGET_ARN
    assert result["mutations_performed"] is False

    assert [
        call[0] for call in iam.mock_calls
    ] == ["get_user", "list_access_keys"]


def test_chain_revocation_disabled(aws_clients):
    _, iam, _, _ = aws_clients

    responder = real.build_responder()

    result = responder.plan(make_alert(metadata={
        "role_chain": ["production-role"],
    }))

    assert result["planned_chain_role_revocations"] == []
    iam.get_role.assert_not_called()


@pytest.mark.parametrize("metadata", [
    {"attribution_ambiguous": True},
    {"attribution_unresolved": True},
    {"containment_eligible": False},
])
def test_unsafe_attribution_rejected(aws_clients, metadata):
    _, iam, _, _ = aws_clients

    responder = real.build_responder()

    with pytest.raises(ResponderError):
        responder.plan(make_alert(metadata=metadata))

    assert iam.mock_calls == []


def test_low_severity_rejected(aws_clients):
    _, iam, _, _ = aws_clients
    responder = real.build_responder()

    with pytest.raises(
        ResponderError,
        match="severity_not_actionable",
    ):
        responder.plan(make_alert(severity="LOW"))

    assert iam.mock_calls == []


def invoke_cli(monkeypatch, tmp_path, alert):
    import json
    import sys

    path = tmp_path / "alert.json"
    path.write_text(json.dumps(alert), encoding="utf-8")

    monkeypatch.setattr(sys, "argv", [
        "real_aws_responder",
        "--alert-file",
        str(path),
    ])

    return real.main()


def test_cli_valid_alert(
    monkeypatch, tmp_path, capsys, aws_clients
):
    import json

    _, iam, _, _ = aws_clients

    assert invoke_cli(
        monkeypatch, tmp_path, make_alert()
    ) == 0

    result = json.loads(capsys.readouterr().out)

    assert result["status"] == "DRY_RUN"
    assert result["target"]["arn"] == real.TARGET_ARN
    assert result["mutations_performed"] is False

    assert [call[0] for call in iam.mock_calls] == ["get_user", "get_user", "list_access_keys"]


@pytest.mark.parametrize("overrides", [
    {"account_id": "999999999999"},
    {"caller_arn": real.VALIDATOR_ARN},
    {"originating_principal_arn": None},
    {"quarantine_principal_arn": real.VALIDATOR_ARN},
    {"detection_type": "defense_evasion"},
])
def test_cli_rejects_scope_before_aws(
    monkeypatch, tmp_path, capsys, aws_clients, overrides
):
    import json

    _, iam, _, factory = aws_clients

    assert invoke_cli(
        monkeypatch, tmp_path, make_alert(**overrides)
    ) == 1

    result = json.loads(capsys.readouterr().out)

    assert result["status"] == "REJECTED"
    assert result["mutations_performed"] is False

    factory.assert_not_called()
    assert iam.mock_calls == []


def test_cli_rejects_malformed_json(
    monkeypatch, tmp_path, capsys, aws_clients
):
    import json
    import sys

    _, _, _, factory = aws_clients

    path = tmp_path / "invalid.json"
    path.write_text("{invalid-json", encoding="utf-8")

    monkeypatch.setattr(sys, "argv", [
        "real_aws_responder",
        "--alert-file",
        str(path),
    ])

    assert real.main() == 1

    result = json.loads(capsys.readouterr().out)

    assert result["status"] == "REJECTED"
    assert result["mutations_performed"] is False

    factory.assert_not_called()


def test_cli_rejects_execute_option(
    monkeypatch, aws_clients
):
    import sys

    _, _, _, factory = aws_clients

    monkeypatch.setattr(sys, "argv", [
        "real_aws_responder",
        "--alert-file",
        "unused.json",
        "--execute",
    ])

    with pytest.raises(SystemExit) as exc:
        real.main()

    assert exc.value.code == 2
    factory.assert_not_called()


def test_cli_rejects_resolved_target_mismatch(
    monkeypatch, tmp_path, capsys, aws_clients
):
    import json

    _, iam, _, _ = aws_clients

    iam.get_user.return_value["User"]["Arn"] = (
        f"arn:aws:iam::999999999999:"
        "user/phase4-test-target"
    )

    assert invoke_cli(
        monkeypatch, tmp_path, make_alert()
    ) == 1

    result = json.loads(capsys.readouterr().out)

    assert result["status"] == "REJECTED"
    assert result["mutations_performed"] is False

    assert result["reason"] == "resolved_target_mismatch"

    assert [call[0] for call in iam.mock_calls] == ["get_user"]


def make_cloudtrail_event(
    caller_arn=real.TARGET_ARN,
    event_name="PutUserPolicy",
    event_id=EVENT_ID,
):
    return {
        "eventVersion": "1.09",
        "eventID": event_id,
        "eventTime": datetime.now(timezone.utc).isoformat(),
        "eventSource": "iam.amazonaws.com",
        "eventName": event_name,
        "awsRegion": "us-east-1",
        "recipientAccountId": real.ACCOUNT_ID,
        "userIdentity": {
            "type": "IAMUser",
            "arn": caller_arn,
            "accountId": real.ACCOUNT_ID,
            "userName": caller_arn.rsplit("/", 1)[-1],
            "principalId": PRINCIPAL_ID,
        },
        "requestParameters": {
            "userName": "phase4-test-target",
            "policyName": "Phase4SyntheticTest",
        },
        "responseElements": None,
        "errorCode": "AccessDenied",
        "errorMessage": "Synthetic denied operation",
        "readOnly": False,
        "managementEvent": True,
        "eventCategory": "Management",
    }


def test_detector_responder_integration(
    monkeypatch, tmp_path, capsys, aws_clients
):
    import json

    from detector.cloud_control_plane_detector import (
        CloudControlPlaneDetector,
    )

    _, iam, _, _ = aws_clients

    detector = CloudControlPlaneDetector()
    event = make_cloudtrail_event()

    alerts = detector.process_event(event)

    matches = [
        alert for alert in alerts
        if alert["detection_type"] == "iam_privilege_escalation"
    ]

    assert len(matches) == 1

    alert = matches[0]

    assert alert["severity"] == "HIGH"
    assert alert["account_id"] == real.ACCOUNT_ID
    assert alert["event_id"] == event["eventID"]
    assert alert["event_name"] == "PutUserPolicy"
    assert alert["event_source"] == "iam.amazonaws.com"
    assert alert["caller_arn"] == real.TARGET_ARN
    assert alert["originating_principal_arn"] == real.TARGET_ARN
    assert alert["quarantine_principal_arn"] == real.TARGET_ARN

    assert invoke_cli(
        monkeypatch, tmp_path, alert
    ) == 0

    result = json.loads(capsys.readouterr().out)

    assert result["status"] == "DRY_RUN"
    assert result["target"]["arn"] == real.TARGET_ARN
    assert result["mutations_performed"] is False

    assert [call[0] for call in iam.mock_calls] == ["get_user", "get_user", "list_access_keys"]


@pytest.mark.parametrize("caller_arn", [
    real.VALIDATOR_ARN,
    f"arn:aws:iam::{real.ACCOUNT_ID}:user/unapproved-user",
])
def test_detector_responder_rejects_unauthorized_actor(
    monkeypatch, tmp_path, capsys, aws_clients, caller_arn
):
    import json

    from detector.cloud_control_plane_detector import (
        CloudControlPlaneDetector,
    )

    _, iam, _, factory = aws_clients

    detector = CloudControlPlaneDetector()

    alerts = detector.process_event(
        make_cloudtrail_event(caller_arn=caller_arn)
    )

    matches = [
        alert for alert in alerts
        if alert["detection_type"] == "iam_privilege_escalation"
    ]

    assert len(matches) == 1

    assert invoke_cli(
        monkeypatch, tmp_path, matches[0]
    ) == 1

    result = json.loads(capsys.readouterr().out)

    assert result["status"] == "REJECTED"
    assert result["reason"] == "principal_outside_phase4_scope"
    assert result["mutations_performed"] is False

    factory.assert_not_called()
    assert iam.mock_calls == []


def test_detector_responder_benign_event():
    from detector.cloud_control_plane_detector import (
        CloudControlPlaneDetector,
    )

    detector = CloudControlPlaneDetector()

    event = make_cloudtrail_event(
        event_name="GetUser",
        event_id="phase4-synthetic-benign-001",
    )

    event.pop("errorCode")
    event.pop("errorMessage")
    event["readOnly"] = True

    assert detector.process_event(event) == []


def test_detector_responder_duplicate_event():
    from detector.cloud_control_plane_detector import (
        CloudControlPlaneDetector,
    )

    detector = CloudControlPlaneDetector()
    event = make_cloudtrail_event()

    first = detector.process_event(event)
    second = detector.process_event(event)

    assert len([
        alert for alert in first
        if alert["detection_type"] == "iam_privilege_escalation"
    ]) == 1

    assert second == []


def test_cli_provenance_verified(
    monkeypatch, tmp_path, capsys, aws_clients
):
    sts, iam, session, factory = aws_clients

    assert invoke_cli(
        monkeypatch, tmp_path, make_alert()
    ) == 0

    result = json.loads(capsys.readouterr().out)

    assert result["status"] == "DRY_RUN"
    assert result["mutations_performed"] is False
    assert result["provenance"]["verified"] is True
    assert result["provenance"]["event_id"] == EVENT_ID
    assert result["provenance"]["api_call_outcome"] == "ATTEMPTED"
    assert result["provenance"]["caller_principal_id"] == PRINCIPAL_ID

    factory.assert_called_once()
    sts.get_caller_identity.assert_called_once()
    session.cloudtrail_mock.lookup_events.assert_called_once()

    assert [call[0] for call in iam.mock_calls] == [
        "get_user",
        "get_user",
        "list_access_keys",
    ]

    calls = session.client.call_args_list

    assert [call.args[0] for call in calls] == [
        "sts",
        "iam",
        "cloudtrail",
    ]

    assert calls[2].kwargs["region_name"] == "us-east-1"

    assert all(
        call.kwargs["config"].ignore_configured_endpoint_urls
        for call in calls
    )


def test_cli_provenance_ignores_forged_metadata(
    monkeypatch, tmp_path, capsys, aws_clients
):
    alert = make_alert(
        event_source="ec2.amazonaws.com",
        event_name="AttachUserPolicy",
        severity="CRITICAL",
        api_call_outcome="SUCCEEDED",
        caller_principal_id="FORGED-PRINCIPAL-ID",
        metadata={"role_chain": ["production-role"]},
    )

    assert invoke_cli(
        monkeypatch, tmp_path, alert
    ) == 0

    result = json.loads(capsys.readouterr().out)

    assert result["severity"] == "HIGH"
    assert result["provenance"]["event_source"] == "iam.amazonaws.com"
    assert result["provenance"]["event_name"] == "PutUserPolicy"
    assert result["provenance"]["api_call_outcome"] == "ATTEMPTED"
    assert result["provenance"]["caller_principal_id"] == PRINCIPAL_ID
    assert result["planned_chain_role_revocations"] == []
    assert result["mutations_performed"] is False


@pytest.mark.parametrize("failure,reason", [
    ("missing", "cloudtrail_event_not_found"),
    ("denied", "cloudtrail_lookup_failed"),
    ("endpoint", "unexpected_cloudtrail_endpoint"),
    ("region", "unexpected_cloudtrail_region"),
    ("actor", "cloudtrail_actor_mismatch"),
    ("source", "cloudtrail_source_mismatch"),
    ("operation", "cloudtrail_operation_mismatch"),
    ("principal", "immutable_principal_id_mismatch"),
    ("fabricated", "invalid_cloudtrail_event_id"),
])
def test_cli_provenance_fail_closed(
    monkeypatch, tmp_path, capsys, aws_clients,
    failure, reason
):
    _, iam, session, _ = aws_clients
    cloudtrail = session.cloudtrail_mock

    alert = make_alert()
    event = make_cloudtrail_event()

    if failure == "missing":
        cloudtrail.lookup_events.return_value = {
            "Events": []
        }

    elif failure == "denied":
        cloudtrail.lookup_events.side_effect = (
            RuntimeError("AccessDenied")
        )

    elif failure == "endpoint":
        cloudtrail.meta.endpoint_url = (
            "http://127.0.0.1:4566"
        )

    elif failure == "region":
        cloudtrail.meta.region_name = "eu-north-1"

    elif failure == "actor":
        event["userIdentity"]["arn"] = real.VALIDATOR_ARN

    elif failure == "source":
        event["eventSource"] = "ec2.amazonaws.com"

    elif failure == "operation":
        event["eventName"] = "AttachUserPolicy"

    elif failure == "principal":
        iam.get_user.return_value["User"]["UserId"] = (
            "AIDADIFFERENTUSERID"
        )

    elif failure == "fabricated":
        alert["event_id"] = "fabricated-event"

    if failure in {"actor", "source", "operation"}:
        cloudtrail.lookup_events.return_value = {
            "Events": [{
                "EventId": EVENT_ID,
                "CloudTrailEvent": json.dumps(event),
            }]
        }

    assert invoke_cli(
        monkeypatch, tmp_path, alert
    ) == 1

    result = json.loads(capsys.readouterr().out)

    assert result["status"] == "REJECTED"
    assert result["reason"] == reason
    assert result["mutations_performed"] is False

    iam.list_access_keys.assert_not_called()

    expected_calls = (
        ["get_user"] if failure == "principal" else []
    )

    assert [
        call[0] for call in iam.mock_calls
    ] == expected_calls


@pytest.fixture
def identity_guard_fixture():
    from unittest.mock import Mock
    from types import SimpleNamespace

    iam = Mock()

    iam.meta = SimpleNamespace(
        endpoint_url="https://iam.amazonaws.com"
    )

    username = real.TARGET_ARN.rsplit("/", 1)[-1]

    user = {
        "Arn": real.TARGET_ARN,
        "UserName": username,
        "UserId": PRINCIPAL_ID,
    }

    iam.get_user.return_value = {"User": user}

    alert = make_alert()
    alert["caller_principal_id"] = PRINCIPAL_ID

    return iam, alert, user


def test_identity_guard_accepts_original_identity(
    identity_guard_fixture,
):
    iam, alert, user = identity_guard_fixture

    result = real.revalidate_target_identity(iam, alert)

    assert result == {
        "arn": real.TARGET_ARN,
        "username": user["UserName"],
        "principal_id": PRINCIPAL_ID,
    }

    iam.get_user.assert_called_once_with(
        UserName=user["UserName"]
    )

    assert len(iam.method_calls) == 1


def test_identity_guard_rejects_recreated_user(
    identity_guard_fixture,
):
    iam, alert, user = identity_guard_fixture

    user["UserId"] = "AIDARECREATEDIDENTITY"

    with pytest.raises(
        real.ResponderError,
        match="immutable_principal_id_mismatch",
    ):
        real.revalidate_target_identity(iam, alert)

    assert len(iam.method_calls) == 1


@pytest.mark.parametrize("principal_id", [
    None,
    "",
    " ",
    12345,
    " AIDAEXAMPLE",
    "AIDAEXAMPLE ",
])
def test_identity_guard_rejects_invalid_principal_id(
    identity_guard_fixture, principal_id,
):
    iam, alert, _ = identity_guard_fixture

    alert["caller_principal_id"] = principal_id

    with pytest.raises(
        real.ResponderError,
        match="immutable_principal_id_missing",
    ):
        real.revalidate_target_identity(iam, alert)

    assert iam.method_calls == []


@pytest.mark.parametrize("field,value,reason", [
    (
        "Arn",
        real.VALIDATOR_ARN,
        "resolved_target_mismatch",
    ),
    (
        "Arn",
        "arn:aws:iam::999999999999:user/phase4-test-target",
        "resolved_target_mismatch",
    ),
    (
        "UserName",
        "unapproved-user",
        "resolved_username_mismatch",
    ),
    (
        "UserId",
        None,
        "immutable_principal_id_mismatch",
    ),
])
def test_identity_guard_rejects_identity_mismatch(
    identity_guard_fixture, field, value, reason,
):
    iam, alert, user = identity_guard_fixture

    user[field] = value

    with pytest.raises(
        real.ResponderError,
        match=reason,
    ):
        real.revalidate_target_identity(iam, alert)

    assert len(iam.method_calls) == 1


@pytest.mark.parametrize("field,reason", [
    ("Arn", "resolved_target_mismatch"),
    ("UserName", "resolved_username_mismatch"),
    ("UserId", "immutable_principal_id_mismatch"),
])
def test_identity_guard_rejects_missing_identity_field(
    identity_guard_fixture, field, reason,
):
    iam, alert, user = identity_guard_fixture

    del user[field]

    with pytest.raises(
        real.ResponderError,
        match=reason,
    ):
        real.revalidate_target_identity(iam, alert)


@pytest.mark.parametrize("response", [
    {"User": None},
    {"User": []},
    {"User": "invalid"},
])
def test_identity_guard_rejects_malformed_user_response(
    identity_guard_fixture, response,
):
    iam, alert, _ = identity_guard_fixture

    iam.get_user.return_value = response

    with pytest.raises(
        real.ResponderError,
        match="target_identity_response_invalid",
    ):
        real.revalidate_target_identity(iam, alert)


def test_identity_guard_rejects_lookup_failure(
    identity_guard_fixture,
):
    iam, alert, _ = identity_guard_fixture

    iam.get_user.side_effect = RuntimeError(
        "simulated IAM lookup failure"
    )

    with pytest.raises(
        real.ResponderError,
        match="target_identity_revalidation_failed",
    ):
        real.revalidate_target_identity(iam, alert)


def test_identity_guard_rejects_missing_user_response(
    identity_guard_fixture,
):
    iam, alert, _ = identity_guard_fixture

    iam.get_user.return_value = {}

    with pytest.raises(
        real.ResponderError,
        match="target_identity_revalidation_failed",
    ):
        real.revalidate_target_identity(iam, alert)


def test_identity_guard_rejects_unexpected_endpoint(
    identity_guard_fixture,
):
    iam, alert, _ = identity_guard_fixture

    iam.meta.endpoint_url = "http://127.0.0.1:4566"

    with pytest.raises(
        real.ResponderError,
        match="unexpected_iam_endpoint",
    ):
        real.revalidate_target_identity(iam, alert)

    assert iam.method_calls == []


@pytest.mark.parametrize("field", [
    "caller_arn",
    "originating_principal_arn",
    "quarantine_principal_arn",
])
def test_identity_guard_rejects_unauthorized_principal(
    identity_guard_fixture, field,
):
    iam, alert, _ = identity_guard_fixture

    alert[field] = real.VALIDATOR_ARN

    with pytest.raises(
        real.ResponderError,
        match="principal_outside_phase4_scope",
    ):
        real.revalidate_target_identity(iam, alert)

    assert iam.method_calls == []


def test_identity_guard_rejects_wrong_account(
    identity_guard_fixture,
):
    iam, alert, _ = identity_guard_fixture

    alert["account_id"] = "999999999999"

    with pytest.raises(
        real.ResponderError,
        match="account_mismatch",
    ):
        real.revalidate_target_identity(iam, alert)

    assert iam.method_calls == []


def test_identity_guard_rejects_unsupported_detection(
    identity_guard_fixture,
):
    iam, alert, _ = identity_guard_fixture

    alert["detection_type"] = "role_assumption"

    with pytest.raises(
        real.ResponderError,
        match="detection_outside_phase4_scope",
    ):
        real.revalidate_target_identity(iam, alert)

    assert iam.method_calls == []


@pytest.fixture
def integrated_execution(aws_clients, tmp_path):
    from soar.execution_ledger import ExecutionLedger

    sts, iam, session, _ = aws_clients
    cloudtrail = session.cloudtrail_mock

    directory = tmp_path / "execution"
    directory.mkdir(mode=0o700)

    ledger = ExecutionLedger(
        directory / "replay-ledger.sqlite3"
    )
    ledger.initialize()

    policies = {}
    mutations = []

    keys = [{
        "AccessKeyId": "AKIATEST000000000001",
        "Status": "Active",
    }]

    def get_policy(UserName, PolicyName):
        assert UserName == "phase4-test-target"

        return {
            "PolicyDocument": policies[PolicyName]
        }

    def put_policy(UserName, PolicyName, PolicyDocument):
        assert UserName == "phase4-test-target"

        record = ExecutionLedger(
            ledger.path
        ).inspect(EVENT_ID)

        assert record["state"] == "EXECUTING"

        snapshot = record["rollback_snapshot"]
        principal = snapshot["principals"][0]

        assert principal["immutable_identity"][
            "principal_id"
        ] == PRINCIPAL_ID

        assert PolicyName in principal["intended_policies"]

        mutations.append(("policy", PolicyName))
        policies[PolicyName] = json.loads(PolicyDocument)

    def list_keys(UserName):
        assert UserName == "phase4-test-target"

        return {
            "AccessKeyMetadata": [
                dict(key) for key in keys
            ]
        }

    def update_key(UserName, AccessKeyId, Status):
        assert UserName == "phase4-test-target"

        record = ExecutionLedger(
            ledger.path
        ).inspect(EVENT_ID)

        assert record["state"] == "EXECUTING"

        mutations.append(("key", AccessKeyId, Status))

        for key in keys:
            if key["AccessKeyId"] == AccessKeyId:
                key["Status"] = Status
                return

        raise AssertionError("Unknown key")

    iam.get_user_policy.side_effect = get_policy
    iam.put_user_policy.side_effect = put_policy
    iam.list_access_keys.side_effect = list_keys
    iam.update_access_key.side_effect = update_key

    from soar.approval_store import ApprovalStore

    approval_store = ApprovalStore(
        directory / "execution-approval.json"
    )

    prepared = real.prepare_restricted_approval(
        EVENT_ID, approval_store
    )

    return SimpleNamespace(
        approval_store=approval_store,
        confirmation_digest=prepared["approval_sha256"],
        ledger=ledger,
        sts=sts,
        iam=iam,
        cloudtrail=cloudtrail,
        policies=policies,
        keys=keys,
        mutations=mutations,
    )


def execute_with_approval(env, event_id, ledger):
    """Execute using the persisted test approval."""

    return real._execute_restricted_event(
        event_id,
        ledger,
        approval_store=env.approval_store,
        confirmation_digest=env.confirmation_digest,
        confirmed_target=real.TARGET_ARN,
    )


def assert_integrated_no_mutations(env):
    assert env.mutations == []
    env.iam.put_user_policy.assert_not_called()
    env.iam.update_access_key.assert_not_called()
    env.iam.put_role_policy.assert_not_called()
    env.iam.delete_user_policy.assert_not_called()


def test_integrated_execution_verified(
    integrated_execution,
):
    env = integrated_execution

    result = execute_with_approval(env, EVENT_ID, env.ledger)

    assert result["status"] == "QUARANTINE_VERIFIED"
    assert result["mutations_performed"] is True
    assert len(env.mutations) == 3
    assert env.keys[0]["Status"] == "Inactive"

    record = env.ledger.inspect(EVENT_ID)

    assert record["state"] == "COMPLETED"
    assert record["execution_result"] == result

    principal = record["rollback_snapshot"]["principals"][0]

    assert principal["access_keys"][0]["status"] == "Active"

    assert principal["immutable_identity"][
        "principal_id"
    ] == PRINCIPAL_ID

    assert principal["intended_policies"] == env.policies

    env.iam.put_role_policy.assert_not_called()


def test_integrated_execution_duplicate_rejected(
    integrated_execution,
):
    env = integrated_execution

    execute_with_approval(env, EVENT_ID, env.ledger)

    original_mutations = list(env.mutations)

    with pytest.raises(
        ResponderError,
        match="ledger_duplicate_execution",
    ):
        execute_with_approval(env, EVENT_ID, env.ledger)

    assert env.mutations == original_mutations


def test_integrated_execution_missing_provenance(
    integrated_execution,
):
    env = integrated_execution

    env.cloudtrail.lookup_events.return_value = {
        "Events": []
    }

    with pytest.raises(
        ResponderError,
        match="cloudtrail_event_not_found",
    ):
        execute_with_approval(env, EVENT_ID, env.ledger)

    assert_integrated_no_mutations(env)
    assert env.ledger.inspect(EVENT_ID) is None


def test_integrated_execution_successful_event_rejected(
    integrated_execution,
):
    env = integrated_execution

    event = make_cloudtrail_event()

    event.pop("errorCode")
    event.pop("errorMessage")

    env.cloudtrail.lookup_events.return_value = {
        "Events": [{
            "EventId": EVENT_ID,
            "CloudTrailEvent": json.dumps(event),
        }]
    }

    with pytest.raises(
        ResponderError,
        match="execution_outside_denied_attempt_scope",
    ):
        execute_with_approval(env, EVENT_ID, env.ledger)

    assert_integrated_no_mutations(env)
    assert env.ledger.inspect(EVENT_ID) is None


def test_integrated_execution_wrong_actor_rejected(
    integrated_execution,
):
    env = integrated_execution

    event = make_cloudtrail_event(
        caller_arn=real.VALIDATOR_ARN
    )

    env.cloudtrail.lookup_events.return_value = {
        "Events": [{
            "EventId": EVENT_ID,
            "CloudTrailEvent": json.dumps(event),
        }]
    }

    with pytest.raises(
        ResponderError,
        match="cloudtrail_actor_mismatch",
    ):
        execute_with_approval(env, EVENT_ID, env.ledger)

    assert_integrated_no_mutations(env)
    assert env.ledger.inspect(EVENT_ID) is None


def test_integrated_execution_recreated_identity(
    integrated_execution,
):
    from copy import deepcopy

    env = integrated_execution

    original = deepcopy(env.iam.get_user.return_value)
    recreated = deepcopy(original)

    recreated["User"]["UserId"] = "AIDARECREATEDIDENTITY"

    env.iam.get_user.side_effect = [
        original,
        original,
        original,
        original,
        recreated,
    ]

    with pytest.raises(
        ResponderError,
        match="pre_mutation_guard_failed_no_mutations",
    ) as failure:
        execute_with_approval(env, EVENT_ID, env.ledger)

    assert "immutable_principal_id_mismatch" in str(
        failure.value.__cause__
    )

    assert_integrated_no_mutations(env)

    assert env.ledger.inspect(EVENT_ID)["state"] == "RESERVED"


@pytest.mark.parametrize("damage", ["missing", "corrupt"])
def test_integrated_execution_invalid_ledger(
    integrated_execution, damage,
):
    env = integrated_execution

    if damage == "missing":
        env.ledger.path.unlink()
    else:
        env.ledger.path.write_bytes(b"corrupt database")

    with pytest.raises(ResponderError):
        execute_with_approval(env, EVENT_ID, env.ledger)

    assert_integrated_no_mutations(env)


def test_integrated_execution_snapshot_persistence_failure(
    integrated_execution, monkeypatch,
):
    env = integrated_execution

    def fail_persistence(*args, **kwargs):
        raise ResponderError("simulated_persistence_failure")

    monkeypatch.setattr(
        env.ledger,
        "begin_execution",
        fail_persistence,
    )

    with pytest.raises(
        ResponderError,
        match="pre_mutation_guard_failed_no_mutations",
    ):
        execute_with_approval(env, EVENT_ID, env.ledger)

    assert_integrated_no_mutations(env)

    record = env.ledger.inspect(EVENT_ID)

    assert record["state"] == "RESERVED"
    assert record["rollback_snapshot"] is None


def test_integrated_execution_ambiguous_write_outcome(
    integrated_execution,
):
    env = integrated_execution

    original_write = env.iam.put_user_policy.side_effect

    def write_then_timeout(**kwargs):
        original_write(**kwargs)
        raise TimeoutError("simulated lost AWS response")

    env.iam.put_user_policy.side_effect = write_then_timeout

    result = execute_with_approval(env, EVENT_ID, env.ledger)

    assert result["status"] == "QUARANTINE_UNCONFIRMED"
    assert result["mutations_performed"] is None
    assert result["manual_reconciliation_required"] is True

    assert len(env.policies) == 1
    assert len(env.mutations) == 1

    record = env.ledger.inspect(EVENT_ID)

    assert record["state"] == "UNCERTAIN"
    assert record["rollback_snapshot"] is not None


def test_integrated_execution_result_persistence_failure(
    integrated_execution, monkeypatch,
):
    env = integrated_execution

    def fail_finish(*args, **kwargs):
        raise ResponderError("simulated_finish_failure")

    monkeypatch.setattr(
        env.ledger, "finish", fail_finish
    )

    result = execute_with_approval(env, EVENT_ID, env.ledger)

    assert result["status"] == "QUARANTINE_UNCONFIRMED"
    assert result["reason"] == (
        "execution_result_persistence_failed"
    )
    assert result["mutations_performed"] is None
    assert result["manual_reconciliation_required"] is True

    assert len(env.mutations) == 3

    record = env.ledger.inspect(EVENT_ID)

    assert record["state"] == "EXECUTING"
    assert record["rollback_snapshot"] is not None

    with pytest.raises(
        ResponderError,
        match="ledger_duplicate_execution",
    ):
        execute_with_approval(env, EVENT_ID, env.ledger)

    assert len(env.mutations) == 3


def test_integrated_execution_dry_run_nonconsuming(
    integrated_execution, monkeypatch, tmp_path, capsys,
):
    env = integrated_execution

    assert invoke_cli(
        monkeypatch, tmp_path, make_alert()
    ) == 0

    result = json.loads(capsys.readouterr().out)

    assert result["status"] == "DRY_RUN"
    assert env.ledger.inspect(EVENT_ID) is None

    assert_integrated_no_mutations(env)

    executed = execute_with_approval(env, EVENT_ID, env.ledger)

    assert executed["status"] == "QUARANTINE_VERIFIED"


def test_integrated_execution_requires_ledger(
    integrated_execution,
):
    env = integrated_execution

    with pytest.raises(
        ResponderError,
        match="execution_ledger_required",
    ):
        execute_with_approval(env, EVENT_ID, None)

    assert_integrated_no_mutations(env)
    assert env.ledger.inspect(EVENT_ID) is None


@pytest.mark.parametrize("outcome,expected_state", [
    ("verified", "COMPLETED"),
    ("timeout", "UNCERTAIN"),
    ("persistence_failure", "EXECUTING"),
    ("interrupted", "EXECUTING"),
])
def test_integrated_replay_after_ledger_reopening(
    integrated_execution, monkeypatch,
    outcome, expected_state,
):
    from soar.execution_ledger import ExecutionLedger

    env = integrated_execution

    original_write = env.iam.put_user_policy.side_effect

    if outcome == "timeout":
        def write_then_timeout(**kwargs):
            original_write(**kwargs)
            raise TimeoutError("simulated response loss")

        env.iam.put_user_policy.side_effect = (
            write_then_timeout
        )

    elif outcome == "persistence_failure":
        def fail_finish(*args, **kwargs):
            raise ResponderError("simulated persistence failure")

        monkeypatch.setattr(
            env.ledger, "finish", fail_finish
        )

    elif outcome == "interrupted":
        def write_then_interrupt(**kwargs):
            original_write(**kwargs)
            raise KeyboardInterrupt("simulated interruption")

        env.iam.put_user_policy.side_effect = (
            write_then_interrupt
        )

    if outcome == "interrupted":
        with pytest.raises(KeyboardInterrupt):
            execute_with_approval(env, EVENT_ID, env.ledger)
    else:
        result = execute_with_approval(env, EVENT_ID, env.ledger)

        expected_status = (
            "QUARANTINE_VERIFIED"
            if outcome == "verified"
            else "QUARANTINE_UNCONFIRMED"
        )

        assert result["status"] == expected_status

    original_mutations = list(env.mutations)

    assert original_mutations

    reopened = ExecutionLedger(env.ledger.path)

    record = reopened.inspect(EVENT_ID)

    assert record["state"] == expected_state
    assert record["rollback_snapshot"] is not None

    with pytest.raises(
        ResponderError,
        match="ledger_duplicate_execution",
    ):
        execute_with_approval(env, EVENT_ID, reopened)

    assert env.mutations == original_mutations
    assert reopened.inspect(EVENT_ID) == record


@pytest.mark.parametrize("outcome", [
    "verified",
    "uncertain",
])
def test_integrated_replay_different_event_blocked(
    integrated_execution, outcome,
):
    from soar.execution_ledger import ExecutionLedger

    env = integrated_execution

    if outcome == "uncertain":
        original_write = (
            env.iam.put_user_policy.side_effect
        )

        def write_then_timeout(**kwargs):
            original_write(**kwargs)
            raise TimeoutError("simulated response loss")

        env.iam.put_user_policy.side_effect = (
            write_then_timeout
        )

    execute_with_approval(env, EVENT_ID, env.ledger)

    original_mutations = list(env.mutations)

    second_id = (
        "87654321-4321-4321-8321-cba987654321"
    )

    event = make_cloudtrail_event(
        event_id=second_id
    )

    env.cloudtrail.lookup_events.return_value = {
        "Events": [{
            "EventId": second_id,
            "CloudTrailEvent": json.dumps(event),
        }]
    }

    reopened = ExecutionLedger(env.ledger.path)

    # First verify that the original approval cannot
    # authorize a different CloudTrail event.
    with pytest.raises(
        ResponderError,
        match="approval_binding_mismatch",
    ):
        execute_with_approval(env, second_id, reopened)

    assert env.mutations == original_mutations
    assert reopened.inspect(second_id) is None

    # Prepare a genuine approval for the second event.
    # Exclusive ledger protection must still reject it.
    from soar.approval_store import ApprovalStore

    second_store = ApprovalStore(
        env.ledger.path.parent / "second-approval.json"
    )

    prepared = real.prepare_restricted_approval(
        second_id, second_store
    )

    assert prepared["status"] == "APPROVAL_PREPARED"
    assert prepared["mutations_performed"] is False
    assert prepared["approval"]["event_id"] == second_id

    assert env.mutations == original_mutations
    assert reopened.inspect(second_id) is None

    with pytest.raises(
        ResponderError,
        match="ledger_exclusive_execution_blocked",
    ):
        real._execute_restricted_event(
            second_id,
            reopened,
            approval_store=second_store,
            confirmation_digest=prepared["approval_sha256"],
            confirmed_target=real.TARGET_ARN,
        )

    assert env.mutations == original_mutations
    assert reopened.inspect(second_id) is None


def test_integrated_replay_modified_cloudtrail_record(
    integrated_execution,
):
    from soar.execution_ledger import ExecutionLedger

    env = integrated_execution

    execute_with_approval(env, EVENT_ID, env.ledger)

    original_mutations = list(env.mutations)

    original_record = env.ledger.inspect(EVENT_ID)

    event = json.loads(
        env.cloudtrail.lookup_events.return_value[
            "Events"
        ][0]["CloudTrailEvent"]
    )

    event["sourceIPAddress"] = "192.0.2.100"

    env.cloudtrail.lookup_events.return_value = {
        "Events": [{
            "EventId": EVENT_ID,
            "CloudTrailEvent": json.dumps(event),
        }]
    }

    reopened = ExecutionLedger(env.ledger.path)

    with pytest.raises(
        ResponderError,
        match="ledger_event_fingerprint_collision",
    ):
        execute_with_approval(env, EVENT_ID, reopened)

    assert env.mutations == original_mutations

    assert reopened.inspect(
        EVENT_ID
    ) == original_record


def test_integrated_replay_reserved_state_after_failure(
    integrated_execution, monkeypatch,
):
    from soar.execution_ledger import ExecutionLedger

    env = integrated_execution

    def fail_snapshot(*args, **kwargs):
        raise ResponderError("simulated snapshot failure")

    monkeypatch.setattr(
        env.ledger,
        "begin_execution",
        fail_snapshot,
    )

    with pytest.raises(
        ResponderError,
        match="pre_mutation_guard_failed_no_mutations",
    ):
        execute_with_approval(env, EVENT_ID, env.ledger)

    assert_integrated_no_mutations(env)

    reopened = ExecutionLedger(env.ledger.path)

    assert reopened.inspect(
        EVENT_ID
    )["state"] == "RESERVED"

    with pytest.raises(
        ResponderError,
        match="ledger_duplicate_execution",
    ):
        execute_with_approval(env, EVENT_ID, reopened)

    assert_integrated_no_mutations(env)


def test_integrated_replay_canonical_record_order(
    integrated_execution,
):
    from soar.execution_ledger import ExecutionLedger

    env = integrated_execution

    execute_with_approval(env, EVENT_ID, env.ledger)

    original_mutations = list(env.mutations)

    event = json.loads(
        env.cloudtrail.lookup_events.return_value[
            "Events"
        ][0]["CloudTrailEvent"]
    )

    env.cloudtrail.lookup_events.return_value = {
        "Events": [{
            "EventId": EVENT_ID,
            "CloudTrailEvent": json.dumps(
                event, sort_keys=True
            ),
        }]
    }

    reopened = ExecutionLedger(env.ledger.path)

    with pytest.raises(
        ResponderError,
        match="ledger_duplicate_execution",
    ):
        execute_with_approval(env, EVENT_ID, reopened)

    assert env.mutations == original_mutations


def test_prepare_approval_verified(integrated_execution):
    from soar.approval_store import ApprovalStore

    env = integrated_execution

    store = ApprovalStore(
        env.ledger.path.parent / "approval.json"
    )

    result = real.prepare_restricted_approval(
        EVENT_ID, store
    )

    assert result["status"] == "APPROVAL_PREPARED"
    assert result["mutations_performed"] is False
    assert result["operator_confirmation_required"] is True
    assert result["event_id"] == EVENT_ID
    assert result["plan"]["status"] == "DRY_RUN"
    assert result["plan"]["target"]["arn"] == real.TARGET_ARN

    persisted = store.load(result["approval_sha256"])

    assert persisted == result["approval"]
    assert persisted["caller_principal_id"] == PRINCIPAL_ID
    assert persisted["account_id"] == real.ACCOUNT_ID
    assert persisted["target_arn"] == real.TARGET_ARN

    assert env.ledger.inspect(EVENT_ID) is None
    assert_integrated_no_mutations(env)


def test_prepare_approval_requires_store(integrated_execution):
    env = integrated_execution

    with pytest.raises(
        ResponderError, match="approval_store_required"
    ):
        real.prepare_restricted_approval(EVENT_ID, None)

    assert_integrated_no_mutations(env)


def test_prepare_approval_missing_event(integrated_execution):
    from soar.approval_store import ApprovalStore

    env = integrated_execution
    store = ApprovalStore(
        env.ledger.path.parent / "approval.json"
    )

    env.cloudtrail.lookup_events.return_value = {
        "Events": []
    }

    with pytest.raises(
        ResponderError, match="cloudtrail_event_not_found"
    ):
        real.prepare_restricted_approval(EVENT_ID, store)

    assert not store.path.exists()
    assert env.ledger.inspect(EVENT_ID) is None
    assert_integrated_no_mutations(env)


def test_prepare_approval_successful_event_rejected(
    integrated_execution,
):
    from soar.approval_store import ApprovalStore

    env = integrated_execution
    store = ApprovalStore(
        env.ledger.path.parent / "approval.json"
    )

    event = make_cloudtrail_event()
    event.pop("errorCode")
    event.pop("errorMessage")

    env.cloudtrail.lookup_events.return_value = {
        "Events": [{
            "EventId": EVENT_ID,
            "CloudTrailEvent": json.dumps(event),
        }]
    }

    with pytest.raises(
        ResponderError, match="approval_event_outside_scope"
    ):
        real.prepare_restricted_approval(EVENT_ID, store)

    assert not store.path.exists()
    assert env.ledger.inspect(EVENT_ID) is None
    assert_integrated_no_mutations(env)


def test_prepare_approval_wrong_actor_rejected(
    integrated_execution,
):
    from soar.approval_store import ApprovalStore

    env = integrated_execution
    store = ApprovalStore(
        env.ledger.path.parent / "approval.json"
    )

    event = make_cloudtrail_event(
        caller_arn=real.VALIDATOR_ARN
    )

    env.cloudtrail.lookup_events.return_value = {
        "Events": [{
            "EventId": EVENT_ID,
            "CloudTrailEvent": json.dumps(event),
        }]
    }

    with pytest.raises(
        ResponderError, match="cloudtrail_actor_mismatch"
    ):
        real.prepare_restricted_approval(EVENT_ID, store)

    assert not store.path.exists()
    assert_integrated_no_mutations(env)


def test_prepare_approval_replacement_rejected(
    integrated_execution,
):
    from soar.approval_store import ApprovalStore

    env = integrated_execution
    store = ApprovalStore(
        env.ledger.path.parent / "approval.json"
    )

    original = real.prepare_restricted_approval(
        EVENT_ID, store
    )

    with pytest.raises(
        ResponderError, match="approval_already_exists"
    ):
        real.prepare_restricted_approval(EVENT_ID, store)

    assert store.load(
        original["approval_sha256"]
    ) == original["approval"]

    assert env.ledger.inspect(EVENT_ID) is None
    assert_integrated_no_mutations(env)


def test_prepare_approval_identity_changed(
    integrated_execution,
):
    from copy import deepcopy
    from soar.approval_store import ApprovalStore

    env = integrated_execution
    store = ApprovalStore(
        env.ledger.path.parent / "approval.json"
    )

    original = deepcopy(env.iam.get_user.return_value)
    recreated = deepcopy(original)

    recreated["User"]["UserId"] = "AIDARECREATEDIDENTITY"

    env.iam.get_user.side_effect = [
        original,
        original,
        original,
        recreated,
    ]

    with pytest.raises(
        ResponderError,
        match="immutable_principal_id_mismatch",
    ):
        real.prepare_restricted_approval(EVENT_ID, store)

    assert not store.path.exists()
    assert env.ledger.inspect(EVENT_ID) is None
    assert_integrated_no_mutations(env)


def test_prepare_approval_persistence_failure(
    integrated_execution, monkeypatch,
):
    from soar.approval_store import ApprovalStore

    env = integrated_execution
    store = ApprovalStore(
        env.ledger.path.parent / "approval.json"
    )

    def fail_save(*args, **kwargs):
        raise ResponderError(
            "simulated_approval_persistence_failure"
        )

    monkeypatch.setattr(store, "save", fail_save)

    with pytest.raises(
        ResponderError,
        match="simulated_approval_persistence_failure",
    ):
        real.prepare_restricted_approval(EVENT_ID, store)

    assert not store.path.exists()
    assert env.ledger.inspect(EVENT_ID) is None
    assert_integrated_no_mutations(env)


@pytest.fixture
def operator_approval(integrated_execution):
    from soar.approval_store import ApprovalStore

    env = integrated_execution

    store = ApprovalStore(
        env.ledger.path.parent / "approval.json"
    )

    prepared = real.prepare_restricted_approval(
        EVENT_ID, store
    )

    return env, store, prepared


def test_operator_authorization_valid(operator_approval):
    env, store, prepared = operator_approval

    approved = real.require_operator_authorization(
        store,
        prepared["approval_sha256"],
        real.TARGET_ARN,
    )

    assert approved == prepared["approval"]
    assert env.ledger.inspect(EVENT_ID) is None
    assert_integrated_no_mutations(env)


def test_operator_authorization_missing_confirmation(
    operator_approval,
):
    env, store, prepared = operator_approval

    with pytest.raises(
        ResponderError,
        match="operator_confirmation_required",
    ):
        real.require_operator_authorization(
            store, None, real.TARGET_ARN
        )

    assert_integrated_no_mutations(env)


@pytest.mark.parametrize("target", [
    None,
    "",
    real.VALIDATOR_ARN,
    f"arn:aws:iam::{real.ACCOUNT_ID}:root",
    "arn:aws:iam::999999999999:user/phase4-test-target",
])
def test_operator_authorization_wrong_target(
    operator_approval, target,
):
    env, store, prepared = operator_approval

    with pytest.raises(
        ResponderError,
        match="operator_target_confirmation_mismatch",
    ):
        real.require_operator_authorization(
            store,
            prepared["approval_sha256"],
            target,
        )

    assert_integrated_no_mutations(env)


@pytest.mark.parametrize("digest", [
    "",
    "invalid",
    "A" * 64,
    "a" * 63,
    "a" * 65,
])
def test_operator_authorization_invalid_digest(
    operator_approval, digest,
):
    env, store, prepared = operator_approval

    with pytest.raises(
        ResponderError,
        match="approval_confirmation_digest_invalid",
    ):
        real.require_operator_authorization(
            store, digest, real.TARGET_ARN
        )

    assert_integrated_no_mutations(env)


def test_operator_authorization_wrong_digest(
    operator_approval,
):
    env, store, prepared = operator_approval

    wrong_digest = "0" * 64

    assert wrong_digest != prepared["approval_sha256"]

    with pytest.raises(
        ResponderError,
        match="approval_confirmation_digest_mismatch",
    ):
        real.require_operator_authorization(
            store, wrong_digest, real.TARGET_ARN
        )

    assert_integrated_no_mutations(env)


def test_operator_authorization_missing_store(
    operator_approval,
):
    env, store, prepared = operator_approval

    with pytest.raises(
        ResponderError,
        match="approval_store_required",
    ):
        real.require_operator_authorization(
            None,
            prepared["approval_sha256"],
            real.TARGET_ARN,
        )

    assert_integrated_no_mutations(env)


def test_operator_authorization_missing_record(
    operator_approval,
):
    env, store, prepared = operator_approval

    store.path.unlink()

    with pytest.raises(
        ResponderError,
        match="approval_storage_unavailable",
    ):
        real.require_operator_authorization(
            store,
            prepared["approval_sha256"],
            real.TARGET_ARN,
        )

    assert_integrated_no_mutations(env)


def test_operator_authorization_tampered_record(
    operator_approval,
):
    env, store, prepared = operator_approval

    store.path.write_bytes(
        store.path.read_bytes() + b" "
    )

    with pytest.raises(
        ResponderError,
        match="approval_confirmation_digest_mismatch",
    ):
        real.require_operator_authorization(
            store,
            prepared["approval_sha256"],
            real.TARGET_ARN,
        )

    assert_integrated_no_mutations(env)


@pytest.mark.parametrize("field,value,reason", [
    (
        "account_id",
        "999999999999",
        "operator_approval_account_mismatch",
    ),
    (
        "target_arn",
        real.VALIDATOR_ARN,
        "operator_approval_target_mismatch",
    ),
])
def test_operator_authorization_wrong_approval_scope(
    operator_approval, field, value, reason,
):
    from soar.approval_store import ApprovalStore

    env, store, prepared = operator_approval

    modified = dict(prepared["approval"])
    modified[field] = value

    alternate = ApprovalStore(
        store.path.parent / "alternate-approval.json"
    )

    digest = alternate.save(modified)

    with pytest.raises(
        ResponderError, match=reason
    ):
        real.require_operator_authorization(
            alternate, digest, real.TARGET_ARN
        )

    assert env.ledger.inspect(EVENT_ID) is None
    assert_integrated_no_mutations(env)


def test_mandatory_approval_missing_arguments(
    integrated_execution,
):
    env = integrated_execution

    with pytest.raises(TypeError):
        real._execute_restricted_event(
            EVENT_ID, env.ledger
        )

    assert env.ledger.inspect(EVENT_ID) is None
    assert_integrated_no_mutations(env)


@pytest.mark.parametrize("field,value,reason", [
    (
        "approval_store",
        None,
        "approval_store_required",
    ),
    (
        "confirmation_digest",
        None,
        "operator_confirmation_required",
    ),
    (
        "confirmation_digest",
        "invalid",
        "approval_confirmation_digest_invalid",
    ),
    (
        "confirmation_digest",
        "0" * 64,
        "approval_confirmation_digest_mismatch",
    ),
    (
        "confirmed_target",
        real.VALIDATOR_ARN,
        "operator_target_confirmation_mismatch",
    ),
])
def test_mandatory_approval_invalid_confirmation(
    integrated_execution, field, value, reason,
):
    env = integrated_execution

    arguments = {
        "approval_store": env.approval_store,
        "confirmation_digest": env.confirmation_digest,
        "confirmed_target": real.TARGET_ARN,
    }

    arguments[field] = value

    with pytest.raises(ResponderError, match=reason):
        real._execute_restricted_event(
            EVENT_ID,
            env.ledger,
            **arguments,
        )

    assert env.ledger.inspect(EVENT_ID) is None
    assert_integrated_no_mutations(env)


def test_mandatory_approval_missing_record(
    integrated_execution,
):
    env = integrated_execution

    env.approval_store.path.unlink()

    with pytest.raises(
        ResponderError,
        match="approval_storage_unavailable",
    ):
        execute_with_approval(
            env, EVENT_ID, env.ledger
        )

    assert env.ledger.inspect(EVENT_ID) is None
    assert_integrated_no_mutations(env)


def test_mandatory_approval_tampered_record(
    integrated_execution,
):
    env = integrated_execution

    path = env.approval_store.path
    path.write_bytes(path.read_bytes() + b" ")

    with pytest.raises(
        ResponderError,
        match="approval_confirmation_digest_mismatch",
    ):
        execute_with_approval(
            env, EVENT_ID, env.ledger
        )

    assert env.ledger.inspect(EVENT_ID) is None
    assert_integrated_no_mutations(env)


@pytest.mark.parametrize("change", [
    "key_status",
    "additional_key",
    "existing_policy",
])
def test_mandatory_approval_state_changed(
    integrated_execution, change,
):
    env = integrated_execution

    if change == "key_status":
        env.keys[0]["Status"] = "Inactive"

    elif change == "additional_key":
        env.keys.append({
            "AccessKeyId": "AKIATEST000000000002",
            "Status": "Active",
        })

    else:
        env.policies["CCPDQuarantineDenyAll"] = {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Deny",
                "Action": "*",
                "Resource": "*",
            }],
        }

    with pytest.raises(ResponderError):
        execute_with_approval(
            env, EVENT_ID, env.ledger
        )

    assert env.ledger.inspect(EVENT_ID) is None
    assert_integrated_no_mutations(env)


def test_mandatory_approval_tampered_after_reservation(
    integrated_execution, monkeypatch,
):
    env = integrated_execution

    original_reserve = env.ledger.reserve

    def reserve_then_tamper(*args, **kwargs):
        original_reserve(*args, **kwargs)

        path = env.approval_store.path
        path.write_bytes(path.read_bytes() + b" ")

    monkeypatch.setattr(
        env.ledger,
        "reserve",
        reserve_then_tamper,
    )

    with pytest.raises(
        ResponderError,
        match="pre_mutation_guard_failed_no_mutations",
    ) as failure:
        execute_with_approval(
            env, EVENT_ID, env.ledger
        )

    assert "approval_confirmation_digest_mismatch" in str(
        failure.value.__cause__
    )

    assert env.ledger.inspect(EVENT_ID)["state"] == "RESERVED"
    assert_integrated_no_mutations(env)


def test_mandatory_approval_state_changed_after_reservation(
    integrated_execution, monkeypatch,
):
    env = integrated_execution

    original_reserve = env.ledger.reserve

    def reserve_then_change(*args, **kwargs):
        original_reserve(*args, **kwargs)

        env.keys[0]["Status"] = "Inactive"

    monkeypatch.setattr(
        env.ledger,
        "reserve",
        reserve_then_change,
    )

    with pytest.raises(
        ResponderError,
        match="pre_mutation_guard_failed_no_mutations",
    ):
        execute_with_approval(
            env, EVENT_ID, env.ledger
        )

    assert env.ledger.inspect(EVENT_ID)["state"] == "RESERVED"
    assert_integrated_no_mutations(env)
