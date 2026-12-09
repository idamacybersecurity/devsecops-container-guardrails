"""Durable Phase 4 containment execution reservations."""

import hashlib
import json
import os
import sqlite3
import stat

from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from soar.cloud_soar_responder import ResponderError


SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE executions (
    event_id TEXT PRIMARY KEY NOT NULL,
    fingerprint TEXT NOT NULL,
    state TEXT NOT NULL CHECK (
        state IN (
            'RESERVED',
            'EXECUTING',
            'COMPLETED',
            'UNCERTAIN'
        )
    ),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    rollback_snapshot TEXT,
    execution_result TEXT
)
"""


def canonical_json(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def event_identity(alert):
    if not isinstance(alert, dict):
        raise ResponderError("ledger_invalid_alert")

    event_id = alert.get("event_id")

    try:
        if not isinstance(event_id, str):
            raise ValueError("invalid event ID")

        if str(UUID(event_id)) != event_id:
            raise ValueError("invalid event ID")

        fingerprint = hashlib.sha256(
            canonical_json(alert).encode("utf-8")
        ).hexdigest()

    except (ValueError, TypeError) as exc:
        raise ResponderError(
            "ledger_invalid_event_identity"
        ) from exc

    return event_id, fingerprint


def utc_now():
    return datetime.now(timezone.utc).isoformat()


class ExecutionLedger:

    def __init__(self, path):
        self.path = Path(path).absolute()

    def _validate_directory(self):
        parent = self.path.parent

        if parent.is_symlink() or not parent.is_dir():
            raise ResponderError(
                "ledger_directory_invalid"
            )

        info = parent.stat()

        if info.st_uid != os.getuid():
            raise ResponderError(
                "ledger_directory_owner_invalid"
            )

        if stat.S_IMODE(info.st_mode) != 0o700:
            raise ResponderError(
                "ledger_directory_permissions_invalid"
            )

    def _validate_file(self):
        self._validate_directory()

        if self.path.is_symlink():
            raise ResponderError("ledger_symlink_rejected")

        if not self.path.is_file():
            raise ResponderError("ledger_missing")

        info = self.path.stat()

        if info.st_uid != os.getuid():
            raise ResponderError(
                "ledger_owner_invalid"
            )

        if stat.S_IMODE(info.st_mode) != 0o600:
            raise ResponderError(
                "ledger_permissions_invalid"
            )

        if info.st_nlink != 1:
            raise ResponderError(
                "ledger_hardlink_rejected"
            )

    def initialize(self):
        """Explicit provisioning only; never automatic recovery."""

        self._validate_directory()

        flags = os.O_CREAT | os.O_EXCL | os.O_RDWR
        flags |= getattr(os, "O_NOFOLLOW", 0)

        try:
            descriptor = os.open(
                self.path, flags, 0o600
            )
            os.close(descriptor)

            with closing(
                sqlite3.connect(self.path)
            ) as connection:
                connection.execute(
                    "PRAGMA synchronous = FULL"
                )
                connection.execute("BEGIN IMMEDIATE")
                connection.execute(SCHEMA)
                connection.execute(
                    f"PRAGMA user_version = {SCHEMA_VERSION}"
                )
                connection.commit()

            directory_fd = os.open(
                self.path.parent, os.O_DIRECTORY
            )

            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)

        except FileExistsError as exc:
            raise ResponderError(
                "ledger_already_exists"
            ) from exc

        except (OSError, sqlite3.Error) as exc:
            raise ResponderError(
                "ledger_initialization_failed"
            ) from exc

    def _validate_records(self, connection):
        """Reject structurally valid but inconsistent execution records."""

        rows = connection.execute(
            "SELECT event_id, fingerprint, state, "
            "rollback_snapshot, execution_result "
            "FROM executions"
        )

        for event_id, fingerprint, state, snapshot, result in rows:
            try:
                if str(UUID(event_id)) != event_id:
                    raise ValueError("invalid event ID")

                if (
                    not isinstance(fingerprint, str)
                    or len(fingerprint) != 64
                    or any(
                        char not in "0123456789abcdef"
                        for char in fingerprint
                    )
                ):
                    raise ValueError("invalid fingerprint")

                if state == "RESERVED":
                    if snapshot is not None or result is not None:
                        raise ValueError("invalid reservation")
                    continue

                if state not in {
                    "EXECUTING", "COMPLETED", "UNCERTAIN"
                }:
                    raise ValueError("invalid state")

                if snapshot is None:
                    raise ValueError("missing snapshot")

                snapshot_data = json.loads(snapshot)

                if (
                    not isinstance(snapshot_data, dict)
                    or snapshot_data.get("version") != 1
                    or snapshot_data.get("event_id") != event_id
                    or not isinstance(
                        snapshot_data.get("account_id"), str
                    )
                    or not isinstance(
                        snapshot_data.get("principals"), list
                    )
                    or not snapshot_data["principals"]
                ):
                    raise ValueError("invalid snapshot")

                if state == "EXECUTING":
                    if result is not None:
                        raise ValueError("premature result")
                    continue

                if result is None:
                    raise ValueError("missing result")

                result_data = json.loads(result)

                if (
                    not isinstance(result_data, dict)
                    or result_data.get("event_id") != event_id
                ):
                    raise ValueError("invalid result")

                status = result_data.get("status")

                if not isinstance(status, str) or not status:
                    raise ValueError("missing result status")

                if (
                    state == "COMPLETED"
                    and status != "QUARANTINE_VERIFIED"
                ):
                    raise ValueError("unverified completion")

                if (
                    state == "UNCERTAIN"
                    and status == "QUARANTINE_VERIFIED"
                ):
                    raise ValueError("inconsistent result")

            except (ValueError, TypeError, AttributeError) as exc:
                raise ResponderError(
                    "ledger_record_inconsistent"
                ) from exc

    @contextmanager
    def _transaction(self):
        """Open an existing ledger and acquire a write reservation."""

        try:
            self._validate_file()

            uri = self.path.as_uri() + "?mode=rw"

            with closing(sqlite3.connect(
                uri,
                uri=True,
                timeout=5,
            )) as connection:

                connection.execute(
                    "PRAGMA synchronous = FULL"
                )

                connection.execute("BEGIN IMMEDIATE")

                integrity = connection.execute(
                    "PRAGMA integrity_check"
                ).fetchall()

                if integrity != [("ok",)]:
                    raise ResponderError(
                        "ledger_integrity_failed"
                    )

                version = connection.execute(
                    "PRAGMA user_version"
                ).fetchone()[0]

                if version != SCHEMA_VERSION:
                    raise ResponderError(
                        "ledger_schema_version_invalid"
                    )

                schema = connection.execute(
                    "SELECT sql FROM sqlite_master "
                    "WHERE type = 'table' "
                    "AND name = 'executions'"
                ).fetchone()

                if (
                    schema is None
                    or schema[0].strip() != SCHEMA.strip()
                ):
                    raise ResponderError(
                        "ledger_schema_invalid"
                    )

                objects = connection.execute(
                    "SELECT type, name FROM sqlite_master "
                    "ORDER BY type, name"
                ).fetchall()

                expected_objects = [
                    ("index", "sqlite_autoindex_executions_1"),
                    ("table", "executions"),
                ]

                if objects != expected_objects:
                    raise ResponderError(
                        "ledger_unexpected_schema_objects"
                    )

                self._validate_records(connection)

                try:
                    yield connection
                    self._validate_records(connection)
                    connection.commit()

                except BaseException:
                    connection.rollback()
                    raise

        except (OSError, sqlite3.Error) as exc:
            raise ResponderError(
                "ledger_unavailable_or_corrupt"
            ) from exc

    def reserve(self, alert, *, exclusive=False):
        event_id, fingerprint = event_identity(alert)

        with self._transaction() as connection:
            existing = connection.execute(
                "SELECT fingerprint, state "
                "FROM executions WHERE event_id = ?",
                (event_id,),
            ).fetchone()

            if existing is not None:
                if existing[0] != fingerprint:
                    raise ResponderError(
                        "ledger_event_fingerprint_collision"
                    )

                raise ResponderError(
                    "ledger_duplicate_execution"
                )

            if exclusive:
                occupied = connection.execute(
                    "SELECT 1 FROM executions LIMIT 1"
                ).fetchone()

                if occupied is not None:
                    raise ResponderError(
                        "ledger_exclusive_execution_blocked"
                    )

            now = utc_now()

            connection.execute(
                "INSERT INTO executions "
                "(event_id, fingerprint, state, "
                "created_at, updated_at) "
                "VALUES (?, ?, 'RESERVED', ?, ?)",
                (event_id, fingerprint, now, now),
            )

        return event_id

    def _transition(
        self,
        alert,
        expected_state,
        next_state,
        payload_column,
        payload,
    ):
        event_id, fingerprint = event_identity(alert)

        if payload_column not in {
            "rollback_snapshot",
            "execution_result",
        }:
            raise ResponderError(
                "ledger_invalid_payload_column"
            )

        serialized = canonical_json(payload)

        with self._transaction() as connection:
            cursor = connection.execute(
                f"UPDATE executions SET "
                f"state = ?, updated_at = ?, "
                f"{payload_column} = ? "
                f"WHERE event_id = ? "
                f"AND fingerprint = ? "
                f"AND state = ?",
                (
                    next_state,
                    utc_now(),
                    serialized,
                    event_id,
                    fingerprint,
                    expected_state,
                ),
            )

            if cursor.rowcount != 1:
                raise ResponderError(
                    "ledger_invalid_state_transition"
                )

    def begin_execution(self, alert, snapshot):
        if (
            not isinstance(snapshot, dict)
            or snapshot.get("event_id") != alert.get("event_id")
            or snapshot.get("account_id") != alert.get("account_id")
            or not isinstance(snapshot.get("principals"), list)
            or not snapshot["principals"]
        ):
            raise ResponderError(
                "ledger_invalid_rollback_snapshot"
            )

        self._transition(
            alert,
            "RESERVED",
            "EXECUTING",
            "rollback_snapshot",
            snapshot,
        )

    def finish(self, alert, result):
        if (
            not isinstance(result, dict)
            or result.get("event_id") != alert.get("event_id")
        ):
            raise ResponderError(
                "ledger_invalid_execution_result"
            )

        state = (
            "COMPLETED"
            if result.get("status") == "QUARANTINE_VERIFIED"
            else "UNCERTAIN"
        )

        self._transition(
            alert,
            "EXECUTING",
            state,
            "execution_result",
            result,
        )

    def inspect(self, event_id):
        with self._transaction() as connection:
            connection.row_factory = sqlite3.Row

            row = connection.execute(
                "SELECT * FROM executions "
                "WHERE event_id = ?",
                (event_id,),
            ).fetchone()

            if row is None:
                return None

            result = dict(row)

            for field in (
                "rollback_snapshot",
                "execution_result",
            ):
                if result[field] is not None:
                    result[field] = json.loads(
                        result[field]
                    )

            return result
