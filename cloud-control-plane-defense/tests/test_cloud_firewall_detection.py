from datetime import datetime, timezone

import pytest

from detector.cloud_control_plane_detector import (
    CloudControlPlaneDetector,
    ParsedEvent,
)

ACCOUNT = "000000000000"
USER = f"arn:aws:iam::{ACCOUNT}:user/firewall-operator"
OTHER_USER = f"arn:aws:iam::{ACCOUNT}:user/second-operator"

def make_event(event_name, request_parameters, error_code=None,
               caller_arn=USER, event_source="ec2.amazonaws.com"):
    return ParsedEvent(
        event_id=f"firewall-{event_name}",
        event_time=datetime.now(timezone.utc),
        event_source=event_source,
        event_name=event_name,
        account_id=ACCOUNT,
        caller_arn=caller_arn,
        caller_type="IAMUser",
        request_parameters=request_parameters,
        response_elements={},
        raw_detail_type="CloudTrail",
        error_code=error_code,
    )

@pytest.mark.parametrize(
    ("permission", "cidr", "expected"),
    [
        ("ipRanges", "0.0.0.0/0", "0.0.0.0/0"),
        ("ipv6Ranges", "::/0", "::/0"),
    ],
)
def test_public_ingress_generates_high_alert(permission, cidr, expected):
    detector = CloudControlPlaneDetector()
    event = make_event(
        "AuthorizeSecurityGroupIngress",
        {
            "groupId": "sg-12345678",
            "ipPermissions": [{permission: [
                {"cidrIp" if permission == "ipRanges" else "cidrIpv6": cidr}
            ]}],
        },
    )

    alerts = detector._track_cloud_firewall(event)

    assert len(alerts) == 1
    assert alerts[0]["detection_type"] == "cloud_firewall_public_ingress"
    assert alerts[0]["severity"] == "HIGH"
    assert alerts[0]["metadata"]["public_cidrs"] == [expected]
    assert alerts[0]["quarantine_principal_arn"] == USER

def test_private_ingress_generates_medium_modification_alert():
    detector = CloudControlPlaneDetector()
    event = make_event(
        "AuthorizeSecurityGroupIngress",
        {"groupId": "sg-12345678", "ipPermissions": [
            {"ipRanges": [{"cidrIp": "10.0.0.0/8"}]}
        ]},
    )

    alerts = detector._track_cloud_firewall(event)

    assert len(alerts) == 1
    assert alerts[0]["detection_type"] == "cloud_firewall_modification"
    assert alerts[0]["severity"] == "MEDIUM"
    assert alerts[0]["metadata"]["public_cidrs"] == []

def test_security_group_egress_change_generates_medium_alert():
    detector = CloudControlPlaneDetector()
    event = make_event(
        "AuthorizeSecurityGroupEgress",
        {"groupId": "sg-12345678"},
    )

    alerts = detector._track_cloud_firewall(event)

    assert len(alerts) == 1
    assert alerts[0]["detection_type"] == "cloud_firewall_modification"
    assert alerts[0]["severity"] == "MEDIUM"

def test_failed_firewall_api_call_is_detected_as_attempt():
    detector = CloudControlPlaneDetector()
    event = make_event(
        "AuthorizeSecurityGroupIngress",
        {"ipPermissions": [{"ipRanges": [{"cidrIp": "0.0.0.0/0"}]}]},
        error_code="UnauthorizedOperation",
    )

    alerts = detector._track_cloud_firewall(event)

    assert len(alerts) == 1
    assert alerts[0]["api_call_outcome"] == "ATTEMPTED"
    assert alerts[0]["detection_type"] == "cloud_firewall_modification"
    assert alerts[0]["metadata"]["containment_eligible"] is False


def test_wrong_event_source_does_not_alert():
    detector = CloudControlPlaneDetector()
    event = make_event(
        "AuthorizeSecurityGroupIngress",
        {"ipPermissions": [{"ipRanges": [{"cidrIp": "0.0.0.0/0"}]}]},
        event_source="iam.amazonaws.com",
    )

    assert detector._track_cloud_firewall(event) == []

def test_ambiguous_firewall_actor_fails_closed():
    detector = CloudControlPlaneDetector()
    session = f"arn:aws:sts::{ACCOUNT}:assumed-role/operator/shared-session"
    detector._ambiguous_sessions[session] = {USER, OTHER_USER}
    event = make_event(
        "AuthorizeSecurityGroupIngress",
        {"ipPermissions": [{"ipRanges": [{"cidrIp": "0.0.0.0/0"}]}]},
        caller_arn=session,
    )

    alerts = detector._track_cloud_firewall(event)

    assert len(alerts) == 1
    assert alerts[0]["originating_principal_arn"] is None
    assert alerts[0]["quarantine_principal_arn"] is None
    assert alerts[0]["metadata"]["attribution_ambiguous"] is True
    assert set(alerts[0]["metadata"]["candidate_principals"]) == {
        USER, OTHER_USER
    }


def make_cloudtrail_payload(event_name, request_parameters, event_id):
    return {
        "eventVersion": "1.08",
        "userIdentity": {
            "type": "IAMUser",
            "principalId": "firewall-operator",
            "arn": USER,
            "accountId": ACCOUNT,
            "userName": "firewall-operator",
        },
        "eventTime": datetime.now(timezone.utc).isoformat(),
        "eventSource": "ec2.amazonaws.com",
        "eventName": event_name,
        "awsRegion": "eu-north-1",
        "sourceIPAddress": "203.0.113.10",
        "userAgent": "phase3-test",
        "requestParameters": request_parameters,
        "responseElements": {},
        "eventID": event_id,
        "eventType": "AwsApiCall",
        "recipientAccountId": ACCOUNT,
        "readOnly": False,
    }


@pytest.mark.parametrize(
    ("event_name", "request_parameters", "expected_type", "expected_severity"),
    [
        (
            "AuthorizeSecurityGroupIngress",
            {
                "groupId": "sg-integration-01",
                "ipPermissions": [
                    {"ipRanges": [{"cidrIp": "0.0.0.0/0"}]}
                ],
            },
            "cloud_firewall_public_ingress",
            "HIGH",
        ),
        (
            "AuthorizeSecurityGroupEgress",
            {"groupId": "sg-integration-02"},
            "cloud_firewall_modification",
            "MEDIUM",
        ),
    ],
)
def test_process_event_emits_cloud_firewall_alert(
    event_name, request_parameters, expected_type, expected_severity
):
    detector = CloudControlPlaneDetector()
    payload = make_cloudtrail_payload(
        event_name, request_parameters, f"integration-{event_name}"
    )

    alerts = detector.process_event(payload)

    matching = [
        alert for alert in alerts
        if alert["detection_type"] == expected_type
    ]
    assert len(matching) == 1
    assert matching[0]["severity"] == expected_severity
    assert matching[0]["caller_arn"] == USER


def test_process_event_deduplicates_cloud_firewall_event():
    detector = CloudControlPlaneDetector()
    payload = make_cloudtrail_payload(
        "AuthorizeSecurityGroupIngress",
        {
            "groupId": "sg-integration-03",
            "ipPermissions": [
                {"ipRanges": [{"cidrIp": "0.0.0.0/0"}]}
            ],
        },
        "integration-firewall-dedup",
    )

    first = detector.process_event(payload)
    second = detector.process_event(payload)

    assert any(
        alert["detection_type"] == "cloud_firewall_public_ingress"
        for alert in first
    )
    assert second == []


def test_modify_security_group_rules_generates_modification_alert():
    detector = CloudControlPlaneDetector()
    payload = make_cloudtrail_payload(
        "ModifySecurityGroupRules",
        {
            "groupId": "sg-modified-01",
            "securityGroupRules": [
                {
                    "securityGroupRuleId": "sgr-12345678",
                    "securityGroupRule": {
                        "cidrIpv4": "0.0.0.0/0",
                        "isEgress": False,
                    },
                }
            ],
        },
        "integration-modify-security-group-rules",
    )

    alerts = detector.process_event(payload)

    assert len(alerts) == 1
    assert alerts[0]["detection_type"] == "cloud_firewall_public_ingress"
    assert alerts[0]["severity"] == "HIGH"


def test_modify_security_group_rules_public_egress_remains_medium():
    detector = CloudControlPlaneDetector()
    payload = make_cloudtrail_payload(
        "ModifySecurityGroupRules",
        {
            "groupId": "sg-egress-01",
            "securityGroupRules": [
                {
                    "securityGroupRuleId": "sgr-egress-01",
                    "securityGroupRule": {
                        "cidrIpv4": "0.0.0.0/0",
                        "isEgress": True,
                    },
                }
            ],
        },
        "integration-modify-security-group-egress",
    )

    alerts = detector.process_event(payload)

    assert len(alerts) == 1
    assert alerts[0]["detection_type"] == "cloud_firewall_modification"
    assert alerts[0]["severity"] == "MEDIUM"


@pytest.mark.parametrize(
    "event_name",
    [
        "UpdateSecurityGroupRuleDescriptionsIngress",
        "UpdateSecurityGroupRuleDescriptionsEgress",
        "DeleteSecurityGroup",
    ],
)
def test_non_rule_access_changes_do_not_trigger_firewall_alert(event_name):
    detector = CloudControlPlaneDetector()
    payload = make_cloudtrail_payload(
        event_name,
        {"groupId": "sg-metadata-only"},
        f"non-rule-{event_name}",
    )

    assert detector.process_event(payload) == []
