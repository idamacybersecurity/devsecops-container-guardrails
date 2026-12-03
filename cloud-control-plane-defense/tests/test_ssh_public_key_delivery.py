from datetime import datetime, timezone

from detector.cloud_control_plane_detector import CloudControlPlaneDetector

ACCOUNT = "000000000000"
USER = f"arn:aws:iam::{ACCOUNT}:user/ssh-operator"
PUBLIC_KEY = "ssh-ed25519 AAAATESTPRIVATEFIXTURE"


def make_payload(event_id, error_code=None, event_source="ec2-instance-connect.amazonaws.com"):
    payload = {
        "eventVersion": "1.08",
        "userIdentity": {
            "type": "IAMUser",
            "principalId": "ssh-operator",
            "arn": USER,
            "accountId": ACCOUNT,
            "userName": "ssh-operator",
        },
        "eventTime": datetime.now(timezone.utc).isoformat(),
        "eventSource": event_source,
        "eventName": "SendSSHPublicKey",
        "awsRegion": "eu-north-1",
        "requestParameters": {
            "instanceId": "i-0123456789abcdef0",
            "osUser": "ec2-user",
            "SSHKey": {"publicKey": PUBLIC_KEY},
        },
        "responseElements": None,
        "eventID": event_id,
        "eventType": "AwsApiCall",
        "recipientAccountId": ACCOUNT,
        "readOnly": False,
    }
    if error_code:
        payload["errorCode"] = error_code
    return payload


def get_alert(alerts):
    return next(
        alert for alert in alerts
        if alert["detection_type"] == "ssh_public_key_delivery"
    )


def test_successful_ssh_public_key_delivery_is_detected_without_key_disclosure():
    detector = CloudControlPlaneDetector()
    alert = get_alert(detector.process_event(make_payload("ssh-success-001")))

    assert alert["severity"] == "MEDIUM"
    assert alert["api_call_outcome"] == "SUCCEEDED"
    assert alert["metadata"]["instance_id"] == "i-0123456789abcdef0"
    assert alert["metadata"]["os_username"] == "ec2-user"
    assert alert["metadata"]["containment_eligible"] is False
    assert PUBLIC_KEY not in str(alert)
    assert "public_key" not in alert["metadata"]


def test_denied_ssh_public_key_delivery_is_recorded_as_attempt():
    detector = CloudControlPlaneDetector()
    alert = get_alert(
        detector.process_event(
            make_payload("ssh-denied-001", error_code="AccessDenied")
        )
    )

    assert alert["severity"] == "MEDIUM"
    assert alert["api_call_outcome"] == "ATTEMPTED"
    assert alert["metadata"]["containment_eligible"] is False
    assert PUBLIC_KEY not in str(alert)


def test_ssh_public_key_event_with_wrong_source_does_not_alert():
    detector = CloudControlPlaneDetector()
    alerts = detector.process_event(
        make_payload("ssh-wrong-source-001", event_source="iam.amazonaws.com")
    )

    assert not any(
        alert["detection_type"] == "ssh_public_key_delivery"
        for alert in alerts
    )


def test_ssh_public_key_delivery_event_is_deduplicated():
    detector = CloudControlPlaneDetector()
    payload = make_payload("ssh-duplicate-001")

    first = detector.process_event(payload)
    second = detector.process_event(payload)

    assert any(
        alert["detection_type"] == "ssh_public_key_delivery"
        for alert in first
    )
    assert not any(
        alert["detection_type"] == "ssh_public_key_delivery"
        for alert in second
    )
