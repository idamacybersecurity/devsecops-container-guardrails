"""LocalStack SQS consumer for Cloud Control Plane Defense.

The consumer acknowledges a message only after alert output and detector
state have been persisted. It never prints raw event payloads.
"""

from __future__ import annotations

import argparse
import copy
from contextlib import closing, contextmanager
import fcntl
import hashlib
import json
import logging
import os
import sqlite3
from pathlib import Path
import time
from typing import Any
from urllib.parse import urlparse

import boto3

from detector.cloud_control_plane_detector import CloudControlPlaneDetector


LOCALSTACK_ENDPOINT = "http://127.0.0.1:4566"
DEFAULT_REGION = "eu-north-1"
DEFAULT_STATE_PATH = Path("evidence/runtime/detector-state.json")
DEFAULT_ALERT_PATH = Path("evidence/runtime/detector-alerts.jsonl")
CONSUMER_LOCK_PATH = (
    Path(__file__).resolve().parents[1]
    / "evidence/runtime/sqs-consumer.lock"
)

LOGGER = logging.getLogger("cloud_control_plane.sqs_consumer")



@contextmanager
def consumer_process_lock():
    """Ensure only one consumer process runs for this project checkout."""
    lock_path = CONSUMER_LOCK_PATH
    lock_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)

    flags = os.O_CREAT | os.O_RDWR
    flags |= getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(lock_path, flags, 0o600)

    try:
        os.fchmod(descriptor, 0o600)
        try:
            fcntl.flock(
                descriptor,
                fcntl.LOCK_EX | fcntl.LOCK_NB,
            )
        except BlockingIOError as exc:
            raise RuntimeError(
                "Another SQS consumer already holds the process lock"
            ) from exc

        yield
    finally:
        os.close(descriptor)


def validate_queue_url(queue_url: str) -> None:
    """Reject queue URLs that could send this lab consumer to real AWS."""
    parsed = urlparse(queue_url)
    hostname = (parsed.hostname or "").lower()

    allowed = (
        hostname in {"127.0.0.1", "localhost"}
        or hostname.endswith(".localhost.localstack.cloud")
    )
    if parsed.scheme != "http" or not allowed or parsed.port != 4566:
        raise ValueError("Queue URL must point to the LocalStack endpoint")


def normalize_localstack_identity(
    payload: dict[str, Any],
    mapping_path: str | Path,
) -> tuple[dict[str, Any], dict[str, str] | None]:
    """Normalize one specifically mapped LocalStack IAM identity.

    This is a benchmark-only compatibility adapter. It does not modify the
    original payload and never relaxes the detector's global parser.
    """
    if not isinstance(payload, dict):
        return payload, None

    detail = payload.get("detail")
    if not isinstance(detail, dict):
        return payload, None

    identity = detail.get("userIdentity")
    if not isinstance(identity, dict):
        return payload, None

    # Handle the two observed LocalStack malformed identity variants.
    # Both require account ID as principalId and an exact mapped IAM user ARN.
    reported_type = identity.get("type")
    if reported_type not in {"Root", "IAMUser"}:
        return payload, None

    account_id = identity.get("accountId")
    # Fail closed if the event envelope or CloudTrail recipient
    # account conflicts with the identity being normalized.
    envelope_account = payload.get("account")
    recipient_account = detail.get("recipientAccountId")

    if envelope_account not in (None, "", account_id):
        return payload, None

    if recipient_account not in (None, "", account_id):
        return payload, None

    principal_id = identity.get("principalId")
    arn = identity.get("arn")

    if not all(isinstance(v, str) and v for v in
               (account_id, principal_id, arn)):
        return payload, None

    if principal_id != account_id:
        return payload, None

    path = Path(mapping_path)
    if path.is_symlink() or not path.is_file():
        raise ValueError("LocalStack identity map must be a regular file")

    mode = path.stat().st_mode
    if mode & 0o077:
        raise ValueError("LocalStack identity map permissions must be 0600")

    mapping = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(mapping, dict) or mapping.get("version") != 1:
        raise ValueError("Unsupported LocalStack identity map")

    identities = mapping.get("identities")
    if not isinstance(identities, dict):
        raise ValueError("Invalid LocalStack identity map")

    expected = identities.get(arn)
    if not isinstance(expected, dict):
        return payload, None

    expected_account = expected.get("account_id")
    expected_user_id = expected.get("user_id")

    if (
        expected_account != account_id
        or not isinstance(expected_user_id, str)
        or not expected_user_id
        or not arn.startswith(f"arn:aws:iam::{account_id}:user/")
    ):
        return payload, None

    normalized = copy.deepcopy(payload)
    normalized_identity = normalized["detail"]["userIdentity"]
    normalized_identity["type"] = "IAMUser"
    normalized_identity["principalId"] = expected_user_id

    evidence = {
        "adapter": "localstack-identity-compat-v1",
        "source": "LocalStack-only",
        "reported_type": reported_type,
        "reported_principal_id": principal_id,
        "normalized_type": "IAMUser",
        "normalized_principal_id": expected_user_id,
        "matched_iam_user_arn": arn,
    }
    return normalized, evidence


def append_alerts(alert_path: str | Path, alerts: list[dict[str, Any]]) -> None:
    """Append sanitized alerts and fsync them before message acknowledgement."""
    if not alerts:
        return

    path = Path(alert_path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)

    lines = b"".join(
        (
            json.dumps(
                alert,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
            )
            + "\n"
        ).encode("utf-8")
        for alert in alerts
    )

    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    flags |= getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    try:
        os.fchmod(descriptor, 0o600)
        remaining = memoryview(lines)
        while remaining:
            written = os.write(descriptor, remaining)
            if written <= 0:
                raise OSError("Alert log write made no progress")
            remaining = remaining[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)



def _event_ledger_identity(payload: dict[str, Any]) -> tuple[str, str] | None:
    """Return a stable event ID and payload fingerprint for replay checks."""
    detail = payload.get("detail")
    event_id = detail.get("eventID") if isinstance(detail, dict) else None
    if not isinstance(event_id, str) or not event_id:
        event_id = payload.get("id")
    if not isinstance(event_id, str) or not event_id:
        return None

    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    return event_id, hashlib.sha256(canonical).hexdigest()


def _event_ledger_path(state_path: str | Path) -> Path:
    return Path(state_path).with_suffix(".events.sqlite3")


def _prepare_event_ledger(connection: sqlite3.Connection) -> None:
    """Create or safely migrate the permanent one-ID/one-fingerprint ledger."""
    connection.execute("BEGIN IMMEDIATE")
    try:
        exists = connection.execute(
            "SELECT 1 FROM sqlite_master "
            "WHERE type = 'table' AND name = 'processed_events'"
        ).fetchone()

        if not exists:
            connection.execute(
                "CREATE TABLE processed_events ("
                "event_id TEXT PRIMARY KEY NOT NULL, "
                "fingerprint TEXT NOT NULL, "
                "processed_at INTEGER NOT NULL)"
            )
            connection.commit()
            return

        columns = {
            row[1]
            for row in connection.execute(
                "PRAGMA table_info(processed_events)"
            )
        }
        if not {"event_id", "fingerprint"}.issubset(columns):
            raise RuntimeError(
                "Unrecognized event ledger schema; refusing migration"
            )

        if "processed_at" not in columns:
            connection.execute(
                "ALTER TABLE processed_events "
                "ADD COLUMN processed_at INTEGER"
            )
            connection.execute(
                "UPDATE processed_events SET processed_at = ? "
                "WHERE processed_at IS NULL",
                (int(time.time()),),
            )

        conflicts = connection.execute(
            "SELECT event_id, COUNT(DISTINCT fingerprint) "
            "FROM processed_events GROUP BY event_id "
            "HAVING COUNT(DISTINCT fingerprint) > 1 LIMIT 5"
        ).fetchall()
        if conflicts:
            raise RuntimeError(
                "Event ledger contains conflicting fingerprints for "
                f"event IDs {[row[0] for row in conflicts]}; "
                "manual review required"
            )

        primary_key = [
            row[1]
            for row in sorted(
                (row for row in connection.execute(
                    "PRAGMA table_info(processed_events)"
                ) if row[5]),
                key=lambda row: row[5],
            )
        ]

        if primary_key == ["event_id"]:
            connection.commit()
            return

        if primary_key != ["event_id", "fingerprint"]:
            raise RuntimeError(
                "Unsupported event ledger primary key; refusing migration"
            )

        connection.execute(
            "CREATE TABLE processed_events_new ("
            "event_id TEXT PRIMARY KEY NOT NULL, "
            "fingerprint TEXT NOT NULL, "
            "processed_at INTEGER NOT NULL)"
        )
        connection.execute(
            "INSERT INTO processed_events_new "
            "(event_id, fingerprint, processed_at) "
            "SELECT event_id, fingerprint, MAX(processed_at) "
            "FROM processed_events GROUP BY event_id, fingerprint"
        )
        connection.execute("DROP TABLE processed_events")
        connection.execute(
            "ALTER TABLE processed_events_new RENAME TO processed_events"
        )
        connection.commit()
    except Exception:
        connection.rollback()
        raise





def _ledger_contains(
    state_path: str | Path, identity: tuple[str, str] | None
) -> bool:
    """Return exact replay status and reject event-ID fingerprint collisions."""
    if identity is None:
        return False

    path = _event_ledger_path(state_path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)

    with closing(sqlite3.connect(path)) as connection:
        _prepare_event_ledger(connection)
        row = connection.execute(
            "SELECT fingerprint FROM processed_events WHERE event_id = ?",
            (identity[0],),
        ).fetchone()

    path.chmod(0o600)
    if row is None:
        return False
    if row[0] != identity[1]:
        raise ValueError(
            "Event ID collision in SQS ledger: payload fingerprint differs"
        )
    return True


def _record_ledger_event(
    state_path: str | Path, identity: tuple[str, str] | None
) -> None:
    """Persist an event ID exactly once with its immutable fingerprint."""
    if identity is None:
        return

    path = _event_ledger_path(state_path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)

    with closing(sqlite3.connect(path)) as connection:
        connection.execute("PRAGMA synchronous = FULL")
        _prepare_event_ledger(connection)
        existing = connection.execute(
            "SELECT fingerprint FROM processed_events WHERE event_id = ?",
            (identity[0],),
        ).fetchone()

        if existing is not None:
            if existing[0] != identity[1]:
                raise ValueError(
                    "Event ID collision while recording SQS ledger entry"
                )
        else:
            connection.execute(
                "INSERT INTO processed_events "
                "(event_id, fingerprint, processed_at) VALUES (?, ?, ?)",
                (*identity, int(time.time())),
            )
        connection.commit()

    path.chmod(0o600)


def process_sqs_message(
    sqs_client: Any,
    queue_url: str,
    message: dict[str, Any],
    detector: CloudControlPlaneDetector,
    state_path: str | Path,
    alert_path: str | Path,
    alert_queue_url: str | None = None,
) -> dict[str, Any]:
    """Process one message; publish alerts before acknowledging its input."""
    receipt_handle = message.get("ReceiptHandle")
    message_id = message.get("MessageId", "unknown")

    if not isinstance(receipt_handle, str) or not receipt_handle:
        raise ValueError("SQS message has no valid receipt handle")

    # Keep a rollback point because process_event mutates detector state.
    previous_state = copy.deepcopy(detector.__dict__)
    state_persisted = False

    try:
        body = message.get("Body")
        if not isinstance(body, str):
            raise ValueError("SQS message body is not text")

        payload = json.loads(body)

        identity_map_path = os.environ.get(
            "CCPD_LOCALSTACK_IDENTITY_MAP_PATH"
        )
        identity_evidence = None

        if identity_map_path:
            validate_queue_url(queue_url)
            payload, identity_evidence = normalize_localstack_identity(
                payload, identity_map_path
            )

        ledger_identity = _event_ledger_identity(payload)
        is_replay = _ledger_contains(state_path, ledger_identity)
        alerts = [] if is_replay else detector.process_event(payload)

        if identity_evidence:
            for alert in alerts:
                alert["identity_normalization"] = identity_evidence

        # Required ordering: durable alert -> durable detector state -> ACK.
        append_alerts(alert_path, alerts)

        # Publish normalized detector alerts to an optional downstream
        # queue. Publish before state persistence and input ACK so a
        # failed publish cannot silently lose an alert. Delivery can be
        # duplicated after a crash; downstream event_id checkpointing
        # must therefore remain enabled.
        if alert_queue_url:
            for alert in alerts:
                sqs_client.send_message(
                    QueueUrl=alert_queue_url,
                    MessageBody=json.dumps(
                        alert, sort_keys=True, separators=(",", ":")
                    ),
                )

        detector.save_state(state_path)
        state_persisted = True
        if not is_replay:
            _record_ledger_event(state_path, ledger_identity)

        sqs_client.delete_message(
            QueueUrl=queue_url,
            ReceiptHandle=receipt_handle,
        )

        return {
            "message_id": message_id,
            "alert_count": len(alerts),
            "acknowledged": True,
        }
    except Exception:
        # Do not roll back after a successful state write: a failed ACK
        # must leave memory consistent with the persisted deduplication state.
        if not state_persisted:
            detector.__dict__.clear()
            detector.__dict__.update(previous_state)
        raise


def build_sqs_client():
    """Create a client pinned to LocalStack with non-AWS lab credentials."""
    return boto3.client(
        "sqs",
        endpoint_url=LOCALSTACK_ENDPOINT,
        region_name=DEFAULT_REGION,
        aws_access_key_id="test",
        aws_secret_access_key="test",
    )


def _load_sensitive_role_callers() -> dict[str, list[str]]:
    raw_config = os.environ.get(
        "CCPD_SENSITIVE_ROLE_ALLOWED_CALLERS",
        '{"arn:aws:iam::000000000000:role/cloud-control-plane-defense-production":'
        '["arn:aws:iam::000000000000:role/cloud-control-plane-defense-cicd"]}',
    )
    config = json.loads(raw_config)
    if not isinstance(config, dict):
        raise ValueError("CCPD_SENSITIVE_ROLE_ALLOWED_CALLERS must be a JSON object")
    return config


def _load_expected_role_callers() -> dict[str, list[str]]:
    raw_config = os.environ.get(
        "CCPD_EXPECTED_ROLE_CALLERS",
        '{"arn:aws:iam::000000000000:role/cloud-control-plane-defense-cicd":'
        '["arn:aws:iam::000000000000:role/cloud-control-plane-defense-developer"],'
        '"arn:aws:iam::000000000000:role/cloud-control-plane-defense-production":'
        '["arn:aws:iam::000000000000:role/cloud-control-plane-defense-cicd"]}',
    )
    config = json.loads(raw_config)
    if not isinstance(config, dict):
        raise ValueError("CCPD_EXPECTED_ROLE_CALLERS must be a JSON object")
    return config


def _run_consumer_unlocked(
    queue_url: str,
    state_path: Path,
    alert_path: Path,
    *,
    once: bool = False,
    alert_queue_url: str | None = None,
) -> None:
    validate_queue_url(queue_url)

    sqs = build_sqs_client()
    sensitive_role_callers = _load_sensitive_role_callers()
    expected_role_callers = _load_expected_role_callers()

    detector = CloudControlPlaneDetector(
        enumeration_window_seconds=int(
            os.environ.get("CCPD_ENUMERATION_WINDOW_SECONDS", "30")
        ),
        enumeration_threshold=int(
            os.environ.get("CCPD_ENUMERATION_THRESHOLD", "3")
        ),
        sensitive_role_callers=sensitive_role_callers,
        expected_role_callers=expected_role_callers,
    )

    if state_path.exists():
        detector.restore_state(state_path)
        LOGGER.info("Restored detector state.")
    else:
        detector.save_state(state_path)
        LOGGER.info("Created initial detector state.")

    while True:
        try:
            response = sqs.receive_message(
                QueueUrl=queue_url,
                MaxNumberOfMessages=10,
                WaitTimeSeconds=0 if once else 10,
                VisibilityTimeout=60,
            )
        except Exception as exc:
            LOGGER.error(
                "SQS receive failed; error_type=%s",
                type(exc).__name__,
            )
            if once:
                raise
            time.sleep(2)
            continue

        messages = response.get("Messages", [])
        if not isinstance(messages, list):
            messages = []

        for message in messages:
            message_id = message.get("MessageId", "unknown")
            try:
                result = process_sqs_message(
                    sqs,
                    queue_url,
                    message,
                    detector,
                    state_path,
                    alert_path,
                    alert_queue_url=alert_queue_url,
                )
                LOGGER.info(
                    "Message processed: message_id=%s alerts=%d acknowledged=%s",
                    result["message_id"],
                    result["alert_count"],
                    result["acknowledged"],
                )
            except Exception as exc:
                # Never include the message body or exception text here.
                LOGGER.error(
                    "Message left for retry: message_id=%s error_type=%s",
                    message_id,
                    type(exc).__name__,
                )

        if once:
            break


def run_consumer(
    queue_url: str,
    state_path: Path,
    alert_path: Path,
    *,
    once: bool = False,
    alert_queue_url: str | None = None,
) -> None:
    """Run the consumer while holding the project-wide process lock."""
    with consumer_process_lock():
        _run_consumer_unlocked(
            queue_url,
            state_path,
            alert_path,
            once=once,
            alert_queue_url=alert_queue_url,
        )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Consume LocalStack CloudTrail security events from SQS."
    )
    parser.add_argument(
        "--queue-url",
        default=os.environ.get("SECURITY_EVENT_QUEUE_URL"),
        help="LocalStack SQS queue URL; defaults to SECURITY_EVENT_QUEUE_URL.",
    )
    parser.add_argument(
        "--alert-queue-url",
        default=os.environ.get("CCPD_ALERT_QUEUE_URL"),
        help="Optional LocalStack SQS queue for normalized detector alerts.",
    )
    parser.add_argument(
        "--state-path",
        type=Path,
        default=DEFAULT_STATE_PATH,
    )
    parser.add_argument(
        "--alert-path",
        type=Path,
        default=DEFAULT_ALERT_PATH,
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Receive one batch and exit.",
    )
    args = parser.parse_args()

    if not args.queue_url:
        parser.error(
            "Provide --queue-url or set SECURITY_EVENT_QUEUE_URL."
        )

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    run_consumer(
        args.queue_url,
        args.state_path,
        args.alert_path,
        once=args.once,
        alert_queue_url=args.alert_queue_url,
    )


if __name__ == "__main__":
    main()
