from datetime import datetime, timezone

from detector.cloud_control_plane_detector import CloudControlPlaneDetector

ACCOUNT = "000000000000"
USER = f"arn:aws:iam::{ACCOUNT}:user/instance-operator"


def make_payload(event_id, request_parameters, error_code=None):
    payload = {
        "eventVersion": "1.08",
        "userIdentity": {
            "type": "IAMUser",
            "principalId": "instance-operator",
            "arn": USER,
            "accountId": ACCOUNT,
            "userName": "instance-operator",
        },
        "eventTime": datetime.now(timezone.utc).isoformat(),
        "eventSource": "ec2.amazonaws.com",
        "eventName": "TerminateInstances",
        "awsRegion": "eu-north-1",
        "requestParameters": request_parameters,
        "responseElements": {},
        "eventID": event_id,
        "eventType": "AwsApiCall",
        "recipientAccountId": ACCOUNT,
        "readOnly": False,
    }
    if error_code:
        payload["errorCode"] = error_code
    return payload


def test_successful_instance_termination_is_high_and_detection_only():
    detector = CloudControlPlaneDetector()
    payload = make_payload(
        "terminate-success-001",
        {"instancesSet": {"items": [
            {"instanceId": "i-0123456789abcdef0"},
            {"instanceId": "i-0fedcba9876543210"},
        ]}},
    )

    alerts = detector.process_event(payload)

    alert = next(a for a in alerts if a["detection_type"] == "cloud_instance_termination")
    assert alert["severity"] == "HIGH"
    assert alert["metadata"]["instance_ids"] == [
        "i-0123456789abcdef0", "i-0fedcba9876543210"
    ]
    assert alert["api_call_outcome"] == "SUCCEEDED"
    assert alert["metadata"]["containment_eligible"] is False


def test_denied_instance_termination_is_recorded_as_attempt():
    detector = CloudControlPlaneDetector()
    payload = make_payload(
        "terminate-denied-001",
        {"instancesSet": {"items": [{"instanceId": "i-0123456789abcdef0"}]}},
        "UnauthorizedOperation",
    )

    alerts = detector.process_event(payload)

    alert = next(a for a in alerts if a["detection_type"] == "cloud_instance_termination")
    assert alert["severity"] == "MEDIUM"
    assert alert["api_call_outcome"] == "ATTEMPTED"
    assert alert["metadata"]["containment_eligible"] is False


def test_termination_with_wrong_event_source_does_not_alert():
    detector = CloudControlPlaneDetector()
    payload = make_payload(
        "terminate-wrong-source-001",
        {"instancesSet": {"items": [{"instanceId": "i-0123456789abcdef0"}]}},
    )
    payload["eventSource"] = "iam.amazonaws.com"

    alerts = detector.process_event(payload)

    assert not any(
        a["detection_type"] == "cloud_instance_termination" for a in alerts
    )


def test_termination_event_is_deduplicated():
    detector = CloudControlPlaneDetector()
    payload = make_payload(
        "terminate-duplicate-001",
        {"instancesSet": {"items": [{"instanceId": "i-0123456789abcdef0"}]}},
    )

    first = detector.process_event(payload)
    second = detector.process_event(payload)

    assert any(a["detection_type"] == "cloud_instance_termination" for a in first)
    assert not any(a["detection_type"] == "cloud_instance_termination" for a in second)
