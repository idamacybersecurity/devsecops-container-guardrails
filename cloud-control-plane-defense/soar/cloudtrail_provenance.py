"""Restricted Phase 4 CloudTrail event provenance verification."""

import hashlib
import json
from datetime import datetime, timedelta, timezone
from uuid import UUID

from detector.cloud_control_plane_detector import (
    CloudControlPlaneDetector,
    parse_event,
)
from soar.cloud_soar_responder import ResponderError


CLOUDTRAIL_REGION = "us-east-1"
CLOUDTRAIL_ENDPOINT = (
    "https://cloudtrail.us-east-1.amazonaws.com"
)

MAX_EVENT_AGE = timedelta(minutes=60)
MAX_CLOCK_SKEW = timedelta(seconds=60)


def verify_cloudtrail_event(
    cloudtrail,
    iam,
    event_id,
    expected_account,
    expected_target,
    now=None,
):
    """Retrieve, validate and regenerate a scoped detection."""

    if cloudtrail.meta.endpoint_url != CLOUDTRAIL_ENDPOINT:
        raise ResponderError(
            "unexpected_cloudtrail_endpoint"
        )

    if cloudtrail.meta.region_name != CLOUDTRAIL_REGION:
        raise ResponderError(
            "unexpected_cloudtrail_region"
        )

    if iam.meta.endpoint_url != "https://iam.amazonaws.com":
        raise ResponderError("unexpected_iam_endpoint")

    if not isinstance(event_id, str):
        raise ResponderError("invalid_cloudtrail_event_id")

    try:
        if str(UUID(event_id)) != event_id:
            raise ValueError("noncanonical UUID")
    except ValueError as exc:
        raise ResponderError(
            "invalid_cloudtrail_event_id"
        ) from exc

    now = now or datetime.now(timezone.utc)

    if now.tzinfo is None:
        raise ResponderError("invalid_verification_time")

    try:
        response = cloudtrail.lookup_events(
            LookupAttributes=[
                {
                    "AttributeKey": "EventId",
                    "AttributeValue": event_id,
                }
            ],
            StartTime=now - MAX_EVENT_AGE,
            EndTime=now + MAX_CLOCK_SKEW,
            MaxResults=50,
        )
    except Exception as exc:
        raise ResponderError(
            "cloudtrail_lookup_failed"
        ) from exc

    events = response.get("Events", [])

    if not events:
        raise ResponderError("cloudtrail_event_not_found")

    if len(events) != 1 or response.get("NextToken"):
        raise ResponderError("cloudtrail_event_ambiguous")

    record = events[0]

    if record.get("EventId") != event_id:
        raise ResponderError("cloudtrail_event_id_mismatch")

    try:
        raw = json.loads(record["CloudTrailEvent"])
        parsed = parse_event(raw)
    except (KeyError, TypeError, ValueError) as exc:
        raise ResponderError(
            "invalid_cloudtrail_record"
        ) from exc

    if raw.get("eventID") != event_id:
        raise ResponderError("cloudtrail_event_id_mismatch")

    if parsed.account_id != expected_account:
        raise ResponderError("cloudtrail_account_mismatch")

    if raw.get("recipientAccountId") != expected_account:
        raise ResponderError("cloudtrail_recipient_mismatch")

    if raw["userIdentity"].get("accountId") != expected_account:
        raise ResponderError("cloudtrail_actor_account_mismatch")

    if parsed.event_source != "iam.amazonaws.com":
        raise ResponderError("cloudtrail_source_mismatch")

    if parsed.event_name != "PutUserPolicy":
        raise ResponderError("cloudtrail_operation_mismatch")

    if parsed.caller_type != "IAMUser":
        raise ResponderError("cloudtrail_actor_type_mismatch")

    if parsed.caller_arn != expected_target:
        raise ResponderError("cloudtrail_actor_mismatch")

    if raw.get("managementEvent") is not True:
        raise ResponderError("not_management_event")

    if raw.get("readOnly") is not False:
        raise ResponderError("not_write_event")

    if parsed.event_time < now - MAX_EVENT_AGE:
        raise ResponderError("cloudtrail_event_stale")

    if parsed.event_time > now + MAX_CLOCK_SKEW:
        raise ResponderError("cloudtrail_event_in_future")

    if not parsed.caller_principal_id:
        raise ResponderError("cloudtrail_principal_id_missing")

    username = expected_target.rsplit("/", 1)[-1]

    if parsed.request_parameters.get("userName") != username:
        raise ResponderError("cloudtrail_requested_user_mismatch")

    try:
        user = iam.get_user(UserName=username)["User"]
    except Exception as exc:
        raise ResponderError(
            "cloudtrail_principal_verification_failed"
        ) from exc

    if user.get("Arn") != expected_target:
        raise ResponderError("resolved_target_mismatch")

    if user.get("UserId") != parsed.caller_principal_id:
        raise ResponderError("immutable_principal_id_mismatch")

    detector = CloudControlPlaneDetector()
    alerts = detector.process_event(raw)

    matches = [
        alert for alert in alerts
        if alert.get("detection_type")
        == "iam_privilege_escalation"
    ]

    if len(matches) != 1:
        raise ResponderError("verified_detection_missing")

    alert = matches[0]

    if alert.get("severity") != "HIGH":
        raise ResponderError("verified_severity_mismatch")

    for field in (
        "caller_arn",
        "originating_principal_arn",
        "quarantine_principal_arn",
    ):
        if alert.get(field) != expected_target:
            raise ResponderError(
                "verified_principal_mismatch"
            )

    canonical_record = json.dumps(
        raw,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")

    alert["cloudtrail_record_sha256"] = hashlib.sha256(
        canonical_record
    ).hexdigest()

    return alert
