"""Phase 4 CloudTrail provenance safety regression tests."""

import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from soar import real_aws_responder as real
from soar import cloudtrail_provenance as provenance
from soar.cloud_soar_responder import ResponderError


NOW = datetime(
    2026, 12, 8, 10, 30, tzinfo=timezone.utc
)

EVENT_ID = "12345678-1234-4234-8234-123456789abc"
PRINCIPAL_ID = "AIDAEXAMPLEPHASE4TEST1"


def make_event():
    return {
        "eventVersion": "1.09",
        "eventID": EVENT_ID,
        "eventTime": (
            NOW - timedelta(minutes=5)
        ).isoformat(),
        "eventSource": "iam.amazonaws.com",
        "eventName": "PutUserPolicy",
        "awsRegion": "us-east-1",
        "recipientAccountId": real.ACCOUNT_ID,
        "userIdentity": {
            "type": "IAMUser",
            "arn": real.TARGET_ARN,
            "accountId": real.ACCOUNT_ID,
            "principalId": PRINCIPAL_ID,
            "userName": "phase4-test-target",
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


@pytest.fixture
def clients():
    cloudtrail = Mock()
    iam = Mock()

    cloudtrail.meta = SimpleNamespace(
        endpoint_url=provenance.CLOUDTRAIL_ENDPOINT,
        region_name=provenance.CLOUDTRAIL_REGION,
    )

    iam.meta = SimpleNamespace(
        endpoint_url="https://iam.amazonaws.com"
    )

    cloudtrail.lookup_events.return_value = {
        "Events": [{
            "EventId": EVENT_ID,
            "CloudTrailEvent": json.dumps(make_event()),
        }]
    }

    iam.get_user.return_value = {
        "User": {
            "Arn": real.TARGET_ARN,
            "UserId": PRINCIPAL_ID,
            "UserName": "phase4-test-target",
        }
    }

    return cloudtrail, iam


def verify(clients, event_id=EVENT_ID):
    cloudtrail, iam = clients

    return provenance.verify_cloudtrail_event(
        cloudtrail=cloudtrail,
        iam=iam,
        event_id=event_id,
        expected_account=real.ACCOUNT_ID,
        expected_target=real.TARGET_ARN,
        now=NOW,
    )


def replace_event(clients, event):
    cloudtrail, _ = clients

    cloudtrail.lookup_events.return_value[
        "Events"
    ][0]["CloudTrailEvent"] = json.dumps(event)


def test_valid_provenance(clients):
    cloudtrail, iam = clients

    alert = verify(clients)

    assert alert["event_id"] == EVENT_ID
    assert alert["account_id"] == real.ACCOUNT_ID
    assert alert["caller_arn"] == real.TARGET_ARN
    assert alert["caller_principal_id"] == PRINCIPAL_ID
    assert alert["quarantine_principal_arn"] == real.TARGET_ARN
    assert alert["detection_type"] == "iam_privilege_escalation"
    assert alert["severity"] == "HIGH"
    assert alert["api_call_outcome"] == "ATTEMPTED"
    assert alert["error_code"] == "AccessDenied"

    cloudtrail.lookup_events.assert_called_once_with(
        LookupAttributes=[{
            "AttributeKey": "EventId",
            "AttributeValue": EVENT_ID,
        }],
        StartTime=NOW - provenance.MAX_EVENT_AGE,
        EndTime=NOW + provenance.MAX_CLOCK_SKEW,
        MaxResults=50,
    )

    iam.get_user.assert_called_once_with(
        UserName="phase4-test-target"
    )

    assert [call[0] for call in iam.mock_calls] == [
        "get_user"
    ]


@pytest.mark.parametrize("event_id", [
    None,
    "",
    "fabricated-event",
    EVENT_ID.upper(),
])
def test_invalid_event_id(clients, event_id):
    cloudtrail, iam = clients

    with pytest.raises(
        ResponderError,
        match="invalid_cloudtrail_event_id",
    ):
        verify(clients, event_id)

    cloudtrail.lookup_events.assert_not_called()
    assert iam.mock_calls == []


@pytest.mark.parametrize("service", [
    "cloudtrail",
    "iam",
])
def test_unexpected_endpoint(clients, service):
    cloudtrail, iam = clients

    client = {
        "cloudtrail": cloudtrail,
        "iam": iam,
    }[service]

    client.meta.endpoint_url = "http://127.0.0.1:4566"

    with pytest.raises(
        ResponderError,
        match=f"unexpected_{service}_endpoint",
    ):
        verify(clients)

    cloudtrail.lookup_events.assert_not_called()
    assert iam.mock_calls == []


def test_unexpected_region(clients):
    cloudtrail, iam = clients
    cloudtrail.meta.region_name = "eu-north-1"

    with pytest.raises(
        ResponderError,
        match="unexpected_cloudtrail_region",
    ):
        verify(clients)

    cloudtrail.lookup_events.assert_not_called()
    assert iam.mock_calls == []


def test_missing_event(clients):
    cloudtrail, iam = clients
    cloudtrail.lookup_events.return_value = {"Events": []}

    with pytest.raises(
        ResponderError,
        match="cloudtrail_event_not_found",
    ):
        verify(clients)

    assert iam.mock_calls == []


def test_ambiguous_event(clients):
    cloudtrail, iam = clients

    events = cloudtrail.lookup_events.return_value["Events"]
    events.append(dict(events[0]))

    with pytest.raises(
        ResponderError,
        match="cloudtrail_event_ambiguous",
    ):
        verify(clients)

    assert iam.mock_calls == []


def test_unexpected_pagination(clients):
    cloudtrail, iam = clients

    cloudtrail.lookup_events.return_value[
        "NextToken"
    ] = "unexpected-token"

    with pytest.raises(
        ResponderError,
        match="cloudtrail_event_ambiguous",
    ):
        verify(clients)

    assert iam.mock_calls == []


def test_lookup_failure(clients):
    cloudtrail, iam = clients

    cloudtrail.lookup_events.side_effect = RuntimeError(
        "AccessDenied"
    )

    with pytest.raises(
        ResponderError,
        match="cloudtrail_lookup_failed",
    ):
        verify(clients)

    assert iam.mock_calls == []


def test_outer_event_id_mismatch(clients):
    cloudtrail, iam = clients

    cloudtrail.lookup_events.return_value[
        "Events"
    ][0]["EventId"] = "different-event"

    with pytest.raises(
        ResponderError,
        match="cloudtrail_event_id_mismatch",
    ):
        verify(clients)

    assert iam.mock_calls == []


def test_malformed_record(clients):
    cloudtrail, iam = clients

    cloudtrail.lookup_events.return_value[
        "Events"
    ][0]["CloudTrailEvent"] = "{invalid-json"

    with pytest.raises(
        ResponderError,
        match="invalid_cloudtrail_record",
    ):
        verify(clients)

    assert iam.mock_calls == []


@pytest.mark.parametrize(
    "field,value,reason",
    [
        (
            "eventID",
            "different-event",
            "cloudtrail_event_id_mismatch",
        ),
        (
            "recipientAccountId",
            "999999999999",
            "cloudtrail_account_mismatch",
        ),
        (
            "eventSource",
            "ec2.amazonaws.com",
            "cloudtrail_source_mismatch",
        ),
        (
            "eventName",
            "AttachUserPolicy",
            "cloudtrail_operation_mismatch",
        ),
        (
            "managementEvent",
            False,
            "not_management_event",
        ),
        (
            "readOnly",
            True,
            "not_write_event",
        ),
        (
            "eventTime",
            (NOW - timedelta(minutes=61)).isoformat(),
            "cloudtrail_event_stale",
        ),
        (
            "eventTime",
            (NOW + timedelta(seconds=61)).isoformat(),
            "cloudtrail_event_in_future",
        ),
        (
            "requestParameters",
            {"userName": "unapproved-user"},
            "cloudtrail_requested_user_mismatch",
        ),
    ],
)
def test_invalid_event_scope(
    clients, field, value, reason
):
    _, iam = clients

    event = make_event()
    event[field] = value

    replace_event(clients, event)

    with pytest.raises(ResponderError, match=reason):
        verify(clients)

    assert iam.mock_calls == []


@pytest.mark.parametrize("actor", [
    real.VALIDATOR_ARN,
    f"arn:aws:iam::{real.ACCOUNT_ID}:user/unapproved-user",
])
def test_unauthorized_actor(clients, actor):
    _, iam = clients

    event = make_event()
    event["userIdentity"]["arn"] = actor

    replace_event(clients, event)

    with pytest.raises(
        ResponderError,
        match="cloudtrail_actor_mismatch",
    ):
        verify(clients)

    assert iam.mock_calls == []


def test_missing_principal_id(clients):
    _, iam = clients

    event = make_event()
    event["userIdentity"].pop("principalId")

    replace_event(clients, event)

    with pytest.raises(
        ResponderError,
        match="cloudtrail_principal_id_missing",
    ):
        verify(clients)

    assert iam.mock_calls == []


def test_recreated_iam_user_rejected(clients):
    _, iam = clients

    iam.get_user.return_value["User"]["UserId"] = (
        "AIDADIFFERENTUSERID"
    )

    with pytest.raises(
        ResponderError,
        match="immutable_principal_id_mismatch",
    ):
        verify(clients)


def test_resolved_arn_mismatch(clients):
    _, iam = clients

    iam.get_user.return_value["User"]["Arn"] = (
        real.VALIDATOR_ARN
    )

    with pytest.raises(
        ResponderError,
        match="resolved_target_mismatch",
    ):
        verify(clients)


def test_iam_lookup_failure(clients):
    _, iam = clients

    iam.get_user.side_effect = RuntimeError("AccessDenied")

    with pytest.raises(
        ResponderError,
        match="cloudtrail_principal_verification_failed",
    ):
        verify(clients)


def test_successful_operation_classification(clients):
    event = make_event()

    event.pop("errorCode")
    event.pop("errorMessage")

    replace_event(clients, event)

    alert = verify(clients)

    assert alert["api_call_outcome"] == "SUCCEEDED"
    assert alert["error_code"] is None


def test_cloudtrail_record_fingerprint_matches_original(clients):
    import hashlib
    import json

    cloudtrail, iam = clients

    raw = json.loads(
        cloudtrail.lookup_events.return_value[
            "Events"
        ][0]["CloudTrailEvent"]
    )

    expected = hashlib.sha256(
        json.dumps(
            raw,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("utf-8")
    ).hexdigest()

    alert = verify(clients)

    assert alert["cloudtrail_record_sha256"] == expected
    assert len(expected) == 64


def test_cloudtrail_fingerprint_changes_with_record(clients):
    import json

    cloudtrail, iam = clients

    original = verify(clients)

    raw = json.loads(
        cloudtrail.lookup_events.return_value[
            "Events"
        ][0]["CloudTrailEvent"]
    )

    raw["sourceIPAddress"] = "192.0.2.10"

    replace_event(clients, raw)

    modified = verify(clients)

    assert original["event_id"] == modified["event_id"]

    assert (
        original["cloudtrail_record_sha256"]
        != modified["cloudtrail_record_sha256"]
    )


def test_cloudtrail_fingerprint_ignores_json_key_order(clients):
    import json

    cloudtrail, iam = clients

    original = verify(clients)

    raw = json.loads(
        cloudtrail.lookup_events.return_value[
            "Events"
        ][0]["CloudTrailEvent"]
    )

    reordered = dict(reversed(list(raw.items())))

    replace_event(clients, reordered)

    modified = verify(clients)

    assert (
        original["cloudtrail_record_sha256"]
        == modified["cloudtrail_record_sha256"]
    )
