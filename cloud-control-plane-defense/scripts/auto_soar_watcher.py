#!/usr/bin/env python3
"""Autonomous detector-to-SOAR watcher (dry-run unless --execute).

The responder and IAM client are initialized once and reused for every alert.
The SQS detector remains a separate process.
"""
import argparse
import json
import stat
import secrets
import hmac
import hashlib
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import boto3

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from soar.cloud_soar_responder import (  # noqa: E402
    SUPPORTED_DETECTIONS,
    CloudSOARResponder,
    ResponderError,
    load_config,
)


def actionable(alert):
    if not isinstance(alert, dict):
        return False
    if alert.get("severity") not in {"HIGH", "CRITICAL"}:
        return False
    if alert.get("detection_type") not in SUPPORTED_DETECTIONS:
        return False

    metadata = alert.get("metadata", {})
    if not isinstance(metadata, dict):
        return False
    if (
        alert.get("detection_type") in {
            "cloud_firewall_public_ingress",
            "cloud_firewall_modification",
            "cloud_instance_termination",
            "iam_account_creation",
            "ssh_public_key_delivery",
            "password_spraying",
            "credential_file_access",
        }
        or metadata.get("containment_eligible") is False
    ):
        return False
    if (
        metadata.get("attribution_ambiguous") is True
        or metadata.get("attribution_unresolved") is True
    ):
        return False

    # An absent target may use the caller; an explicit None must fail closed.
    target = (
        alert["quarantine_principal_arn"]
        if "quarantine_principal_arn" in alert
        else alert.get("caller_arn")
    )
    return (
        isinstance(target, str)
        and bool(target.strip())
        and not target.endswith(":root")
    )


def initialize_responder(config_path):
    """Load and validate configuration, then initialize the responder once."""
    path = Path(config_path)
    if not path.is_absolute():
        path = ROOT / path

    config = load_config(path)
    endpoint = config.get("localstack_endpoint")
    parsed = urlparse(endpoint or "")

    if (
        parsed.scheme != "http"
        or parsed.hostname not in {"127.0.0.1", "localhost"}
        or parsed.port != 4566
    ):
        raise ResponderError("endpoint_must_be_localstack_loopback")

    iam = boto3.client(
        "iam",
        endpoint_url=endpoint,
        region_name=config.get("region", "eu-north-1"),
        aws_access_key_id="test",
        aws_secret_access_key="test",
    )

    responder = CloudSOARResponder(
        iam_client=iam,
        expected_account_id=config["expected_account_id"],
        break_glass_principals=config.get(
            "break_glass_principals", []
        ),
        protected_principals=config.get("protected_principals", []),
        deny_policy_name=config.get(
            "deny_policy_name", "CCPDQuarantineDenyAll"
        ),
        session_policy_name=config.get(
            "session_revocation_policy_name",
            "AWSRevokeOlderSessions",
        ),
        session_buffer_seconds=config.get(
            "session_revocation_buffer_seconds", 30
        ),
    )
    return responder


def process_alert(responder, alert, execute, containment_time=None):
    """Run responder logic, preserving the original time across replays."""
    try:
        if execute:
            if containment_time is None:
                return responder.execute(alert)
            return responder.execute(
                alert, containment_time=containment_time
            )
        return responder.plan(alert)
    except Exception as exc:
        response = getattr(exc, "response", None)
        error = response.get("Error", {}) if isinstance(response, dict) else {}
        return {
            "status": "REJECTED",
            "error_type": type(exc).__name__,
            "error_code": error.get("Code") if isinstance(error, dict) else None,
            "errors": (
                str(exc)
                if isinstance(exc, ResponderError)
                else "operation_failed"
            ),
        }


def process_with_retry(
    responder, alert, execute, max_attempts=3,
    base_delay=1.0, sleep=time.sleep, containment_time=None,
):
    """Retry until the responder reports QUARANTINE_VERIFIED.

    Dry-run never retries. Returns (result, attempts_used).
    """
    out = {}
    for attempt in range(1, max(1, max_attempts) + 1):
        out = process_alert(
            responder, alert, execute,
            containment_time=containment_time,
        )
        if not execute or out.get("status") == "QUARANTINE_VERIFIED":
            return out, attempt
        if attempt < max_attempts:
            sleep(base_delay * (2 ** (attempt - 1)))
    return out, max(1, max_attempts)



CHECKPOINT_VERSION = 1


def _integrity_key_path(data_path):
    return Path(str(data_path) + ".integrity.key")


def _integrity_key(data_path, create=False):
    """Read a protected 32-byte key, creating it only for new data."""
    key_path = _integrity_key_path(data_path)
    key_path.parent.mkdir(parents=True, exist_ok=True)

    if key_path.is_symlink():
        raise RuntimeError("integrity_key_must_not_be_symlink")

    if not key_path.exists():
        if not create:
            raise RuntimeError("integrity_key_missing")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(key_path, flags, 0o600)
        except FileExistsError:
            descriptor = None

        if descriptor is not None:
            try:
                key = secrets.token_bytes(32)
                os.write(descriptor, key)
                os.fsync(descriptor)
            finally:
                os.close(descriptor)

            directory_fd = os.open(key_path.parent, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)

    try:
        mode = stat.S_IMODE(key_path.stat().st_mode)
        if mode & 0o077:
            raise RuntimeError("integrity_key_permissions_invalid")
        key = key_path.read_bytes()
    except OSError as exc:
        raise RuntimeError("integrity_key_unreadable") from exc

    if len(key) != 32:
        raise RuntimeError("integrity_key_invalid")
    return key


def _canonical_json(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )


def _integrity_mac(value, key):
    return hmac.new(
        key, _canonical_json(value).encode("utf-8"), hashlib.sha256
    ).hexdigest()



def _action_log_anchor_path(log_path):
    return Path(str(log_path) + ".integrity.anchor")


def _write_action_log_anchor(log_path, records, key):
    """Atomically persist an authenticated count and final chain hash."""
    head_hash = "0" * 64
    if records:
        head_hash = hashlib.sha256(
            _canonical_json(records[-1]).encode("utf-8")
        ).hexdigest()

    payload = {
        "record_count": len(records),
        "head_hash": head_hash,
    }
    signed = dict(payload)
    signed["_integrity"] = _integrity_mac(payload, key)

    anchor_path = _action_log_anchor_path(log_path)
    temporary = anchor_path.with_name(anchor_path.name + ".tmp")

    with temporary.open("w", encoding="utf-8") as handle:
        os.chmod(temporary, 0o600)
        handle.write(_canonical_json(signed) + "\n")
        handle.flush()
        os.fsync(handle.fileno())

    os.replace(temporary, anchor_path)
    os.chmod(anchor_path, 0o600)

    directory_fd = os.open(anchor_path.parent, os.O_RDONLY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def _read_verified_action_log(log_path, key=None):
    """Verify every chained record and its independently authenticated anchor."""
    path = Path(log_path)
    if not path.exists():
        return []

    if key is None:
        key = _integrity_key(path, create=False)

    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise RuntimeError("action_log_unreadable") from exc

    if raw and not raw.endswith(b"\n"):
        raise RuntimeError("action_log_incomplete_record")

    records = []
    previous_hash = "0" * 64

    for line_number, raw_line in enumerate(raw.splitlines(), start=1):
        try:
            record = json.loads(raw_line)
        except (ValueError, UnicodeDecodeError) as exc:
            raise RuntimeError(
                f"action_log_invalid_record:{line_number}"
            ) from exc

        if not isinstance(record, dict):
            raise RuntimeError(f"action_log_invalid_record:{line_number}")

        supplied_mac = record.get("_integrity")
        supplied_previous = record.get("_previous_hash")

        if (
            not isinstance(supplied_mac, str)
            or supplied_previous != previous_hash
        ):
            raise RuntimeError(f"action_log_chain_invalid:{line_number}")

        unsigned = dict(record)
        unsigned.pop("_integrity", None)

        if not hmac.compare_digest(
            supplied_mac, _integrity_mac(unsigned, key)
        ):
            raise RuntimeError(f"action_log_integrity_invalid:{line_number}")

        records.append(record)
        previous_hash = hashlib.sha256(
            _canonical_json(record).encode("utf-8")
        ).hexdigest()

    anchor_path = _action_log_anchor_path(path)
    if not anchor_path.exists():
        raise RuntimeError("action_log_anchor_missing")

    try:
        anchor = json.loads(anchor_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RuntimeError("action_log_anchor_unreadable") from exc

    if not isinstance(anchor, dict):
        raise RuntimeError("action_log_anchor_invalid")

    supplied_anchor_mac = anchor.get("_integrity")
    unsigned_anchor = dict(anchor)
    unsigned_anchor.pop("_integrity", None)

    if (
        not isinstance(supplied_anchor_mac, str)
        or not hmac.compare_digest(
            supplied_anchor_mac, _integrity_mac(unsigned_anchor, key)
        )
    ):
        raise RuntimeError("action_log_anchor_integrity_invalid")

    expected_head = previous_hash if records else "0" * 64
    if (
        anchor.get("record_count") != len(records)
        or anchor.get("head_hash") != expected_head
    ):
        raise RuntimeError("action_log_anchor_mismatch")

    return records

def save_checkpoint(path, checkpoint):
    """Persist an authenticated watcher checkpoint atomically."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    key = _integrity_key(path, create=True)

    payload = dict(checkpoint)
    payload.pop("_integrity", None)
    payload["_integrity"] = _integrity_mac(payload, key)

    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        os.chmod(temporary, 0o600)
        handle.write(json.dumps(payload, sort_keys=True) + "\n")
        handle.flush()
        os.fsync(handle.fileno())

    os.replace(temporary, path)
    os.chmod(path, 0o600)

    directory_fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)



def load_checkpoint(path, alerts_path, log_path):
    """Load authenticated state or safely migrate a legacy unsigned log."""
    path = Path(path)
    log_path = Path(log_path)

    if path.exists():
        try:
            checkpoint = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise RuntimeError("watcher_checkpoint_unreadable") from exc

        if (
            not isinstance(checkpoint, dict)
            or checkpoint.get("version") != CHECKPOINT_VERSION
            or not isinstance(checkpoint.get("offset"), int)
            or checkpoint["offset"] < 0
            or not isinstance(checkpoint.get("events"), dict)
        ):
            raise RuntimeError("watcher_checkpoint_invalid")

        try:
            key = _integrity_key(path, create=False)
        except RuntimeError as exc:
            raise RuntimeError("watcher_checkpoint_unreadable") from exc

        supplied_mac = checkpoint.get("_integrity")
        unsigned = dict(checkpoint)
        unsigned.pop("_integrity", None)

        if (
            not isinstance(supplied_mac, str)
            or not hmac.compare_digest(
                supplied_mac, _integrity_mac(unsigned, key)
            )
        ):
            raise RuntimeError("watcher_checkpoint_integrity_invalid")

        checkpoint.pop("_integrity", None)
        return checkpoint

    events = {}

    if log_path.exists() and log_path.stat().st_size:
        key_path = _integrity_key_path(log_path)

        if key_path.exists():
            records = _read_verified_action_log(log_path)
            for record in records:
                event_id = record.get("event_id")
                if event_id and record.get("status") == "QUARANTINE_VERIFIED":
                    events[event_id] = {
                        "status": "completed_execute",
                        "mode": "EXECUTE",
                    }
        else:
            archive = log_path.with_name(log_path.name + ".legacy-unsigned")
            if archive.exists():
                raise RuntimeError("legacy_action_log_archive_already_exists")
            os.replace(log_path, archive)

    alerts_path = Path(alerts_path)
    checkpoint = {
        "version": CHECKPOINT_VERSION,
        "offset": alerts_path.stat().st_size if alerts_path.exists() else 0,
        "events": events,
    }
    save_checkpoint(path, checkpoint)
    return checkpoint




def event_is_complete(record, execute):
    """A dry-run completion must not suppress a later execute-mode action."""
    if not isinstance(record, dict):
        return False
    if record.get("status") == "completed_execute":
        return True
    return (
        not execute
        and record.get("status") == "completed_dry_run"
    )


def begin_checkpoint_event(checkpoint, alert, execute, now=None):
    """Persist an event and its immutable containment timestamp before action."""
    event_id = alert.get("event_id")
    if not event_id:
        raise ValueError("event_id_required")

    events = checkpoint["events"]
    previous = events.get(event_id, {})
    if event_is_complete(previous, execute):
        return None

    requested_mode = "EXECUTE" if execute else "DRY_RUN"
    # Preserve timestamps for same-mode retries only. A DRY_RUN followed
    # by EXECUTE is a new containment operation and needs a fresh cutoff.
    containment_time = (
        previous.get("containment_time")
        if previous.get("mode") == requested_mode
        else None
    )
    if not containment_time:
        containment_time = (
            now or datetime.now(timezone.utc)
        ).astimezone(timezone.utc).isoformat()

    record = {
        "status": "processing",
        "mode": requested_mode,
        "alert": alert,
        "containment_time": containment_time,
    }
    events[event_id] = record
    return record


def finish_checkpoint_event(checkpoint, event_id, execute, verified):
    """Record completion only for a plan or verified execute-mode action."""
    record = checkpoint["events"][event_id]
    if execute and verified:
        record["status"] = "completed_execute"
    elif not execute:
        record["status"] = "completed_dry_run"
    else:
        record["status"] = "failed"
    return record


def action_log_has_verified_event(log_path, event_id):
    """Find a verified event only after authenticating the complete log."""
    records = _read_verified_action_log(log_path)
    return any(
        record.get("event_id") == event_id
        and record.get("status") == "QUARANTINE_VERIFIED"
        for record in records
    )



def append_action_record(log_path, record):
    """Append a signed record, then advance the authenticated log anchor."""
    path = Path(log_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    if not isinstance(record, dict):
        raise ValueError("action_record_must_be_object")
    if "_integrity" in record or "_previous_hash" in record:
        raise ValueError("reserved_action_record_integrity_fields")

    create_key = not path.exists() or path.stat().st_size == 0
    key = _integrity_key(path, create=create_key)
    existing = _read_verified_action_log(path, key=key)

    previous_hash = "0" * 64
    if existing:
        previous_hash = hashlib.sha256(
            _canonical_json(existing[-1]).encode("utf-8")
        ).hexdigest()

    signed = dict(record)
    signed["_previous_hash"] = previous_hash
    signed["_integrity"] = _integrity_mac(signed, key)

    with path.open("a", encoding="utf-8") as handle:
        handle.write(_canonical_json(signed) + "\n")
        handle.flush()
        os.fsync(handle.fileno())

    os.chmod(path, 0o600)

    updated_records = existing + [signed]
    _write_action_log_anchor(path, updated_records, key)


def process_checkpointed_event(
    responder, alert, execute, max_attempts,
    checkpoint, checkpoint_path, log_path,
):
    """Persist intent, contain, durably log, then mark the event complete."""
    event_id = alert.get("event_id")
    if not event_id:
        raise ValueError("event_id_required")

    record = begin_checkpoint_event(checkpoint, alert, execute)
    if record is None:
        return None

    # A crash may have occurred after the verified action log was written
    # but before the checkpoint was marked complete.
    if execute and action_log_has_verified_event(log_path, event_id):
        record["status"] = "completed_execute"
        save_checkpoint(checkpoint_path, checkpoint)
        return None

    # Persist the original timestamp before the first containment attempt.
    save_checkpoint(checkpoint_path, checkpoint)
    containment_time = datetime.fromisoformat(
        record["containment_time"]
    )

    out, attempts = process_with_retry(
        responder,
        alert,
        execute,
        max_attempts,
        containment_time=containment_time,
    )

    action = {
        "mode": "EXECUTE" if execute else "DRY_RUN",
        "event_id": event_id,
        "detection_type": alert.get("detection_type"),
        "target": (out.get("target") or {}).get("arn"),
        "status": out.get("status"),
        "event_to_verified_seconds":
            out.get("event_to_verified_seconds"),
        "execution_duration_seconds":
            out.get("execution_duration_seconds"),
        "verified_controls": out.get("verified_controls"),
        "rollback_state": (
            out.get("rollback_state")
            if out.get("status") == "QUARANTINE_VERIFIED"
            else None
        ),
        "error_type": out.get("error_type"),
        "error_code": out.get("error_code"),
        "errors": out.get("errors"),
        "attempts": attempts,
        "alert_event_time": alert.get("event_time"),
        "watcher_seen_utc": record["containment_time"],
        "logged_utc": datetime.now(timezone.utc).isoformat(),
    }

    append_action_record(log_path, action)
    finish_checkpoint_event(
        checkpoint,
        event_id,
        execute,
        out.get("status") == "QUARANTINE_VERIFIED",
    )
    save_checkpoint(checkpoint_path, checkpoint)
    return action

def complete_jsonl_lines(chunk):
    """Return complete newline-terminated records and consumed byte count."""
    cut = chunk.rfind(b"\n") + 1
    if cut == 0:
        return [], 0
    return chunk[:cut].splitlines(keepends=True), cut

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--queue-url",
        default=os.environ.get("SECURITY_EVENT_QUEUE_URL"),
    )
    ap.add_argument(
        "--no-consumer",
        action="store_true",
        help="Read the alerts file without starting another SQS consumer.",
    )
    ap.add_argument("--config", default="config/soar.json")
    ap.add_argument("--alerts", default="evidence/runtime/auto-alerts.jsonl")
    ap.add_argument("--state", default="evidence/runtime/auto-state.json")
    ap.add_argument("--log", default="evidence/runtime/auto-soar-log.jsonl")
    ap.add_argument(
        "--checkpoint",
        default="evidence/runtime/auto-soar-checkpoint.json",
    )
    ap.add_argument("--duration", type=int, default=90)
    ap.add_argument(
        "--execute",
        action="store_true",
        help="Perform containment. Without it the responder only plans.",
    )
    ap.add_argument(
        "--max-attempts",
        type=int,
        default=3,
        help="Attempts per alert before giving up (execute mode only).",
    )
    a = ap.parse_args()

    if not a.no_consumer and not a.queue_url:
        sys.exit("REFUSED: --queue-url or SECURITY_EVENT_QUEUE_URL is required")

    # Fail closed if configuration or endpoint validation fails.
    try:
        responder = initialize_responder(a.config)
    except Exception as exc:
        reason = (
            str(exc)
            if isinstance(exc, ResponderError)
            else "responder_initialization_failed"
        )
        sys.exit(f"REFUSED: {reason}")

    alerts, log = Path(a.alerts), Path(a.log)
    alerts.parent.mkdir(parents=True, exist_ok=True)
    log.parent.mkdir(parents=True, exist_ok=True)

    checkpoint_path = Path(a.checkpoint)
    checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
    checkpoint = load_checkpoint(checkpoint_path, alerts, log)
    mode = "EXECUTE" if a.execute else "DRY_RUN"

    if alerts.exists() and checkpoint["offset"] > alerts.stat().st_size:
        raise RuntimeError("alerts_file_truncated_below_checkpoint")

    print(f"WATCHER_READY mode={mode}", flush=True)

    consumer = None
    if not a.no_consumer:
        consumer = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "detector.sqs_consumer",
                "--queue-url",
                a.queue_url,
                "--state-path",
                a.state,
                "--alert-path",
                a.alerts,
            ],
            cwd=ROOT,
            env={**os.environ, "PYTHONPATH": str(ROOT)},
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    try:
        # Recover unfinished events from the previous watcher process first.
        for eid, saved in list(checkpoint["events"].items()):
            if (
                saved.get("status") in {"processing", "failed"}
                and saved.get("mode") == mode
                and isinstance(saved.get("alert"), dict)
            ):
                action = process_checkpointed_event(
                    responder,
                    saved["alert"],
                    a.execute,
                    a.max_attempts,
                    checkpoint,
                    checkpoint_path,
                    log,
                )
                if action is not None:
                    print("ACTION " + json.dumps(action), flush=True)

        end = time.monotonic() + a.duration

        while time.monotonic() < end:
            if consumer is not None and consumer.poll() is not None:
                raise RuntimeError("SQS consumer exited unexpectedly")

            if alerts.exists():
                with alerts.open("rb") as handle:
                    handle.seek(checkpoint["offset"])
                    chunk = handle.read()

                complete_lines, cut = complete_jsonl_lines(chunk)
                if cut:

                    for raw_line in complete_lines:
                        line = raw_line.rstrip(b"\\r\\n")
                        try:
                            alert = json.loads(
                                line.decode("utf-8", "replace")
                            )
                        except ValueError:
                            alert = None

                        if (
                            isinstance(alert, dict)
                            and alert.get("event_id")
                            and actionable(alert)
                        ):
                            action = process_checkpointed_event(
                                responder,
                                alert,
                                a.execute,
                                a.max_attempts,
                                checkpoint,
                                checkpoint_path,
                                log,
                            )
                            if action is not None:
                                print(
                                    "ACTION " + json.dumps(action),
                                    flush=True,
                                )

                        # Persist the byte offset only after this complete
                        # line has been handled or safely skipped.
                        checkpoint["offset"] += len(raw_line)
                        save_checkpoint(checkpoint_path, checkpoint)

            time.sleep(0.05)

    finally:
        if consumer is not None:
            consumer.terminate()
            try:
                consumer.wait(timeout=5)
            except subprocess.TimeoutExpired:
                consumer.kill()
                consumer.wait()

    print("WATCHER_DONE", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
