"""Phase 4 persistent containment replay protection tests."""

import json
import multiprocessing
import os
import sqlite3

import pytest

from soar.cloud_soar_responder import ResponderError
from soar.execution_ledger import (
    ExecutionLedger,
    event_identity,
)


EVENT_ID = "12345678-1234-4234-8234-123456789abc"
ACCOUNT_ID = "610287664222"


def make_alert(**overrides):
    alert = {
        "event_id": EVENT_ID,
        "account_id": ACCOUNT_ID,
        "event_source": "iam.amazonaws.com",
        "event_name": "PutUserPolicy",
        "detection_type": "iam_privilege_escalation",
        "severity": "HIGH",
        "caller_principal_id": "AIDAEXAMPLEPHASE4TEST1",
    }
    alert.update(overrides)
    return alert


def make_snapshot():
    return {
        "version": 1,
        "event_id": EVENT_ID,
        "account_id": ACCOUNT_ID,
        "principals": [{
            "principal": {
                "type": "user",
                "name": "phase4-test-target",
            },
            "access_keys": [],
            "inline_policies": {},
        }],
    }


def make_result(status="QUARANTINE_VERIFIED"):
    return {
        "event_id": EVENT_ID,
        "status": status,
        "mutations_performed": True,
    }


@pytest.fixture
def ledger(tmp_path):
    directory = tmp_path / "phase4"
    directory.mkdir(mode=0o700)

    instance = ExecutionLedger(
        directory / "replay-ledger.sqlite3"
    )
    instance.initialize()
    return instance


def test_initialization_permissions(ledger):
    assert ledger.path.is_file()
    assert ledger.path.stat().st_mode & 0o777 == 0o600
    assert ledger.path.parent.stat().st_mode & 0o777 == 0o700


def test_initialization_cannot_overwrite(ledger):
    ledger.reserve(make_alert())

    with pytest.raises(
        ResponderError, match="ledger_already_exists"
    ):
        ledger.initialize()

    assert ledger.inspect(EVENT_ID)["state"] == "RESERVED"


def test_reservation_persisted(ledger):
    assert ledger.reserve(make_alert()) == EVENT_ID

    record = ledger.inspect(EVENT_ID)

    assert record["state"] == "RESERVED"
    assert record["fingerprint"] == event_identity(make_alert())[1]
    assert record["rollback_snapshot"] is None
    assert record["execution_result"] is None


def test_duplicate_reservation_rejected(ledger):
    ledger.reserve(make_alert())

    with pytest.raises(
        ResponderError, match="ledger_duplicate_execution"
    ):
        ledger.reserve(make_alert())


def test_restart_preserves_reservation(ledger):
    ledger.reserve(make_alert())

    restarted = ExecutionLedger(ledger.path)

    with pytest.raises(
        ResponderError, match="ledger_duplicate_execution"
    ):
        restarted.reserve(make_alert())


def test_event_fingerprint_collision_rejected(ledger):
    ledger.reserve(make_alert())

    with pytest.raises(
        ResponderError,
        match="ledger_event_fingerprint_collision",
    ):
        ledger.reserve(make_alert(severity="CRITICAL"))


def test_fingerprint_independent_of_key_order():
    alert = make_alert()
    reordered = dict(reversed(list(alert.items())))

    assert event_identity(alert) == event_identity(reordered)


@pytest.mark.parametrize("event_id", [
    None,
    "",
    "fabricated-event",
    EVENT_ID.upper(),
])
def test_invalid_event_identity_rejected(ledger, event_id):
    with pytest.raises(
        ResponderError,
        match="ledger_invalid_event_identity",
    ):
        ledger.reserve(make_alert(event_id=event_id))


def test_snapshot_persisted_before_execution(ledger):
    alert = make_alert()
    snapshot = make_snapshot()

    ledger.reserve(alert)
    ledger.begin_execution(alert, snapshot)

    restarted = ExecutionLedger(ledger.path)
    record = restarted.inspect(EVENT_ID)

    assert record["state"] == "EXECUTING"
    assert record["rollback_snapshot"] == snapshot
    assert record["execution_result"] is None


def test_successful_execution_recorded(ledger):
    alert = make_alert()
    result = make_result()

    ledger.reserve(alert)
    ledger.begin_execution(alert, make_snapshot())
    ledger.finish(alert, result)

    record = ExecutionLedger(ledger.path).inspect(EVENT_ID)

    assert record["state"] == "COMPLETED"
    assert record["execution_result"] == result
    assert record["rollback_snapshot"] == make_snapshot()


def test_unconfirmed_execution_recorded(ledger):
    alert = make_alert()

    ledger.reserve(alert)
    ledger.begin_execution(alert, make_snapshot())
    ledger.finish(
        alert,
        make_result("QUARANTINE_UNCONFIRMED"),
    )

    assert ledger.inspect(EVENT_ID)["state"] == "UNCERTAIN"


@pytest.mark.parametrize("state", [
    "RESERVED",
    "EXECUTING",
    "COMPLETED",
    "UNCERTAIN",
])
def test_all_execution_states_block_replay(ledger, state):
    alert = make_alert()
    ledger.reserve(alert)

    if state != "RESERVED":
        ledger.begin_execution(alert, make_snapshot())

    if state == "COMPLETED":
        ledger.finish(alert, make_result())

    if state == "UNCERTAIN":
        ledger.finish(
            alert,
            make_result("QUARANTINE_UNCONFIRMED"),
        )

    restarted = ExecutionLedger(ledger.path)

    assert restarted.inspect(EVENT_ID)["state"] == state

    with pytest.raises(
        ResponderError, match="ledger_duplicate_execution"
    ):
        restarted.reserve(alert)


def test_execution_without_reservation_rejected(ledger):
    with pytest.raises(
        ResponderError,
        match="ledger_invalid_state_transition",
    ):
        ledger.begin_execution(
            make_alert(), make_snapshot()
        )


def test_completion_without_execution_rejected(ledger):
    alert = make_alert()
    ledger.reserve(alert)

    with pytest.raises(
        ResponderError,
        match="ledger_invalid_state_transition",
    ):
        ledger.finish(alert, make_result())

    assert ledger.inspect(EVENT_ID)["state"] == "RESERVED"


def test_repeated_begin_execution_rejected(ledger):
    alert = make_alert()

    ledger.reserve(alert)
    ledger.begin_execution(alert, make_snapshot())

    with pytest.raises(
        ResponderError,
        match="ledger_invalid_state_transition",
    ):
        ledger.begin_execution(alert, make_snapshot())


def test_repeated_completion_rejected(ledger):
    alert = make_alert()

    ledger.reserve(alert)
    ledger.begin_execution(alert, make_snapshot())
    ledger.finish(alert, make_result())

    with pytest.raises(
        ResponderError,
        match="ledger_invalid_state_transition",
    ):
        ledger.finish(alert, make_result())


@pytest.mark.parametrize("overrides", [
    {"event_id": "different-event"},
    {"account_id": "999999999999"},
    {"principals": []},
    {"principals": None},
])
def test_invalid_snapshot_rejected(ledger, overrides):
    alert = make_alert()
    snapshot = make_snapshot()
    snapshot.update(overrides)

    ledger.reserve(alert)

    with pytest.raises(
        ResponderError,
        match="ledger_invalid_rollback_snapshot",
    ):
        ledger.begin_execution(alert, snapshot)

    record = ledger.inspect(EVENT_ID)

    assert record["state"] == "RESERVED"
    assert record["rollback_snapshot"] is None


def test_mismatched_execution_result_rejected(ledger):
    alert = make_alert()

    ledger.reserve(alert)
    ledger.begin_execution(alert, make_snapshot())

    result = make_result()
    result["event_id"] = "different-event"

    with pytest.raises(
        ResponderError,
        match="ledger_invalid_execution_result",
    ):
        ledger.finish(alert, result)

    assert ledger.inspect(EVENT_ID)["state"] == "EXECUTING"


def test_missing_ledger_fails_closed(ledger):
    ledger.path.unlink()

    with pytest.raises(
        ResponderError, match="ledger_missing"
    ):
        ledger.reserve(make_alert())

    assert not ledger.path.exists()


def test_corrupt_ledger_fails_closed(ledger):
    ledger.path.write_bytes(b"not a sqlite database")

    with pytest.raises(
        ResponderError,
        match="ledger_unavailable_or_corrupt",
    ):
        ledger.reserve(make_alert())


def test_invalid_schema_version_rejected(ledger):
    with sqlite3.connect(ledger.path) as connection:
        connection.execute("PRAGMA user_version = 99")

    with pytest.raises(
        ResponderError,
        match="ledger_schema_version_invalid",
    ):
        ledger.reserve(make_alert())


def test_missing_schema_rejected(ledger):
    with sqlite3.connect(ledger.path) as connection:
        connection.execute("DROP TABLE executions")

    with pytest.raises(
        ResponderError, match="ledger_schema_invalid"
    ):
        ledger.reserve(make_alert())


def test_insecure_file_permissions_rejected(ledger):
    ledger.path.chmod(0o644)

    with pytest.raises(
        ResponderError,
        match="ledger_permissions_invalid",
    ):
        ledger.reserve(make_alert())


def test_insecure_directory_permissions_rejected(ledger):
    ledger.path.parent.chmod(0o755)

    with pytest.raises(
        ResponderError,
        match="ledger_directory_permissions_invalid",
    ):
        ledger.reserve(make_alert())


def test_symlink_ledger_rejected(ledger):
    original = ledger.path.with_suffix(".original")
    ledger.path.rename(original)
    ledger.path.symlink_to(original)

    with pytest.raises(
        ResponderError, match="ledger_symlink_rejected"
    ):
        ledger.reserve(make_alert())


def test_hardlink_ledger_rejected(ledger):
    os.link(
        ledger.path,
        ledger.path.with_suffix(".hardlink"),
    )

    with pytest.raises(
        ResponderError, match="ledger_hardlink_rejected"
    ):
        ledger.reserve(make_alert())


def test_inspection_does_not_reserve_execution(ledger):
    assert ledger.inspect(EVENT_ID) is None
    assert ledger.inspect(EVENT_ID) is None

    ledger.reserve(make_alert())

    assert ledger.inspect(EVENT_ID)["state"] == "RESERVED"


def _reservation_worker(path, start, results):
    instance = ExecutionLedger(path)

    if not start.wait(10):
        results.put("start_timeout")
        return

    try:
        instance.reserve(make_alert())
        results.put("RESERVED")

    except ResponderError as exc:
        results.put(str(exc))


def test_concurrent_processes_only_one_reservation(ledger):
    context = multiprocessing.get_context("spawn")
    start = context.Event()
    results = context.Queue()

    workers = [
        context.Process(
            target=_reservation_worker,
            args=(str(ledger.path), start, results),
        )
        for _ in range(4)
    ]

    try:
        for worker in workers:
            worker.start()

        start.set()

        outcomes = [
            results.get(timeout=15)
            for _ in workers
        ]

        assert outcomes.count("RESERVED") == 1

        assert outcomes.count(
            "ledger_duplicate_execution"
        ) == 3

        for worker in workers:
            worker.join(timeout=10)
            assert worker.exitcode == 0

    finally:
        for worker in workers:
            if worker.is_alive():
                worker.terminate()
                worker.join()

        results.close()

    assert ledger.inspect(EVENT_ID)["state"] == "RESERVED"


def _interrupted_worker(path):
    instance = ExecutionLedger(path)
    alert = make_alert()

    instance.reserve(alert)
    instance.begin_execution(alert, make_snapshot())

    # Simulate abrupt process termination before completion.
    os._exit(17)


def test_interrupted_process_blocks_retry(ledger):
    context = multiprocessing.get_context("spawn")

    worker = context.Process(
        target=_interrupted_worker,
        args=(str(ledger.path),),
    )

    worker.start()
    worker.join(timeout=15)

    if worker.is_alive():
        worker.terminate()
        worker.join()
        pytest.fail("Interrupted worker timed out")

    assert worker.exitcode == 17

    restarted = ExecutionLedger(ledger.path)
    record = restarted.inspect(EVENT_ID)

    assert record["state"] == "EXECUTING"
    assert record["rollback_snapshot"] == make_snapshot()

    with pytest.raises(
        ResponderError, match="ledger_duplicate_execution"
    ):
        restarted.reserve(make_alert())


@pytest.mark.parametrize("statement", [
    """
    CREATE TRIGGER unexpected_trigger
    BEFORE INSERT ON executions
    BEGIN
        SELECT RAISE(IGNORE);
    END
    """,
    "CREATE TABLE unexpected_table (id TEXT)",
    "CREATE INDEX unexpected_index ON executions(state)",
    "CREATE VIEW unexpected_view AS SELECT * FROM executions",
])
def test_unexpected_schema_objects_rejected(ledger, statement):
    with sqlite3.connect(ledger.path) as connection:
        connection.execute(statement)

    with pytest.raises(
        ResponderError,
        match="ledger_unexpected_schema_objects",
    ):
        ledger.reserve(make_alert())


def test_original_record_fingerprint_collision_rejected(ledger):
    original = make_alert(
        cloudtrail_record_sha256="a" * 64
    )

    modified = make_alert(
        cloudtrail_record_sha256="b" * 64
    )

    ledger.reserve(original)

    with pytest.raises(
        ResponderError,
        match="ledger_event_fingerprint_collision",
    ):
        ledger.reserve(modified)


def test_locked_database_fails_closed(ledger):
    connection = sqlite3.connect(ledger.path)

    try:
        connection.execute("BEGIN IMMEDIATE")

        with pytest.raises(
            ResponderError,
            match="ledger_unavailable_or_corrupt",
        ):
            ledger.reserve(make_alert())

    finally:
        connection.rollback()
        connection.close()

    assert ledger.inspect(EVENT_ID) is None

    assert ledger.reserve(make_alert()) == EVENT_ID


def test_missing_database_during_execution_rejected(ledger):
    alert = make_alert()

    ledger.reserve(alert)

    ledger.path.unlink()

    with pytest.raises(
        ResponderError,
        match="ledger_missing",
    ):
        ledger.begin_execution(
            alert,
            make_snapshot(),
        )

    assert not ledger.path.exists()


def test_corrupt_database_during_execution_rejected(ledger):
    alert = make_alert()

    ledger.reserve(alert)

    ledger.path.write_bytes(
        b"corrupted execution ledger"
    )

    with pytest.raises(
        ResponderError,
        match="ledger_unavailable_or_corrupt",
    ):
        ledger.begin_execution(
            alert,
            make_snapshot(),
        )


@pytest.mark.parametrize("state,snapshot,result", [
    ("RESERVED", "{}", None),
    ("RESERVED", None, "{}"),
    ("EXECUTING", None, None),
    ("EXECUTING", "invalid-json", None),
    ("EXECUTING", "{}", None),
    ("EXECUTING", json.dumps(make_snapshot()), "{}"),
    ("COMPLETED", None, json.dumps(make_result())),
    ("COMPLETED", json.dumps(make_snapshot()), None),
    ("COMPLETED", json.dumps(make_snapshot()), "invalid-json"),
    (
        "COMPLETED",
        json.dumps(make_snapshot()),
        json.dumps(make_result("QUARANTINE_UNCONFIRMED")),
    ),
    (
        "UNCERTAIN",
        json.dumps(make_snapshot()),
        json.dumps(make_result()),
    ),
    (
        "COMPLETED",
        json.dumps(make_snapshot()),
        json.dumps({"event_id": EVENT_ID}),
    ),
])
def test_logical_record_inconsistency_rejected(
    ledger, state, snapshot, result
):
    ledger.reserve(make_alert())

    with sqlite3.connect(ledger.path) as connection:
        connection.execute(
            "UPDATE executions SET state = ?, "
            "rollback_snapshot = ?, execution_result = ? "
            "WHERE event_id = ?",
            (state, snapshot, result, EVENT_ID),
        )

    with pytest.raises(
        ResponderError,
        match="ledger_record_inconsistent",
    ):
        ledger.inspect(EVENT_ID)

    with pytest.raises(
        ResponderError,
        match="ledger_record_inconsistent",
    ):
        ledger.reserve(make_alert())


@pytest.mark.parametrize("fingerprint", [
    "",
    "invalid-fingerprint",
    "g" * 64,
    "A" * 64,
])
def test_logical_invalid_fingerprint_rejected(
    ledger, fingerprint
):
    ledger.reserve(make_alert())

    with sqlite3.connect(ledger.path) as connection:
        connection.execute(
            "UPDATE executions SET fingerprint = ? "
            "WHERE event_id = ?",
            (fingerprint, EVENT_ID),
        )

    with pytest.raises(
        ResponderError,
        match="ledger_record_inconsistent",
    ):
        ledger.inspect(EVENT_ID)


def test_logical_invalid_event_id_rejected(ledger):
    ledger.reserve(make_alert())

    with sqlite3.connect(ledger.path) as connection:
        connection.execute(
            "UPDATE executions SET event_id = ? "
            "WHERE event_id = ?",
            ("invalid-event-id", EVENT_ID),
        )

    with pytest.raises(
        ResponderError,
        match="ledger_record_inconsistent",
    ):
        ledger.inspect(EVENT_ID)


@pytest.mark.parametrize("overrides", [
    {"version": 99},
    {"event_id": "different-event"},
    {"account_id": None},
    {"principals": []},
])
def test_logical_snapshot_inconsistency_rejected(
    ledger, overrides
):
    alert = make_alert()

    ledger.reserve(alert)
    ledger.begin_execution(alert, make_snapshot())

    snapshot = make_snapshot()
    snapshot.update(overrides)

    with sqlite3.connect(ledger.path) as connection:
        connection.execute(
            "UPDATE executions SET rollback_snapshot = ? "
            "WHERE event_id = ?",
            (json.dumps(snapshot), EVENT_ID),
        )

    with pytest.raises(
        ResponderError,
        match="ledger_record_inconsistent",
    ):
        ledger.inspect(EVENT_ID)


def test_logical_result_event_mismatch_rejected(ledger):
    alert = make_alert()

    ledger.reserve(alert)
    ledger.begin_execution(alert, make_snapshot())
    ledger.finish(alert, make_result())

    result = make_result()
    result["event_id"] = "different-event"

    with sqlite3.connect(ledger.path) as connection:
        connection.execute(
            "UPDATE executions SET execution_result = ? "
            "WHERE event_id = ?",
            (json.dumps(result), EVENT_ID),
        )

    with pytest.raises(
        ResponderError,
        match="ledger_record_inconsistent",
    ):
        ledger.inspect(EVENT_ID)


def test_logical_invalid_snapshot_transaction_rolled_back(
    ledger
):
    alert = make_alert()
    snapshot = make_snapshot()
    snapshot["version"] = 99

    ledger.reserve(alert)

    with pytest.raises(
        ResponderError,
        match="ledger_record_inconsistent",
    ):
        ledger.begin_execution(alert, snapshot)

    record = ledger.inspect(EVENT_ID)

    assert record["state"] == "RESERVED"
    assert record["rollback_snapshot"] is None
    assert record["execution_result"] is None


def test_logical_invalid_result_transaction_rolled_back(
    ledger
):
    alert = make_alert()

    ledger.reserve(alert)
    ledger.begin_execution(alert, make_snapshot())

    result = make_result()
    result.pop("status")

    with pytest.raises(
        ResponderError,
        match="ledger_record_inconsistent",
    ):
        ledger.finish(alert, result)

    record = ledger.inspect(EVENT_ID)

    assert record["state"] == "EXECUTING"
    assert record["rollback_snapshot"] == make_snapshot()
    assert record["execution_result"] is None


def test_logical_inconsistent_record_blocks_other_events(
    ledger
):
    ledger.reserve(make_alert())

    with sqlite3.connect(ledger.path) as connection:
        connection.execute(
            "UPDATE executions SET rollback_snapshot = ? "
            "WHERE event_id = ?",
            ("{}", EVENT_ID),
        )

    another_alert = make_alert(
        event_id="87654321-4321-4321-8321-cba987654321"
    )

    with pytest.raises(
        ResponderError,
        match="ledger_record_inconsistent",
    ):
        ledger.reserve(another_alert)

    with sqlite3.connect(ledger.path) as connection:
        count = connection.execute(
            "SELECT COUNT(*) FROM executions"
        ).fetchone()[0]

    assert count == 1


def test_exclusive_reservation_accepts_first_event(ledger):
    alert = make_alert()

    assert ledger.reserve(
        alert, exclusive=True
    ) == alert["event_id"]

    assert ledger.inspect(
        alert["event_id"]
    )["state"] == "RESERVED"


def test_exclusive_reservation_rejects_duplicate_event(ledger):
    alert = make_alert()

    ledger.reserve(alert, exclusive=True)

    with pytest.raises(
        ResponderError,
        match="ledger_duplicate_execution",
    ):
        ledger.reserve(alert, exclusive=True)


def test_exclusive_reservation_rejects_fingerprint_collision(ledger):
    alert = make_alert()

    ledger.reserve(alert, exclusive=True)

    changed = dict(alert)
    changed["severity"] = "CRITICAL"

    with pytest.raises(
        ResponderError,
        match="ledger_event_fingerprint_collision",
    ):
        ledger.reserve(changed, exclusive=True)


@pytest.mark.parametrize("state", [
    "RESERVED",
    "EXECUTING",
    "COMPLETED",
    "UNCERTAIN",
])
def test_exclusive_reservation_blocks_different_event(
    ledger, state,
):
    alert = make_alert()

    ledger.reserve(alert, exclusive=True)

    if state != "RESERVED":
        ledger.begin_execution(
            alert, make_snapshot()
        )

    if state == "COMPLETED":
        ledger.finish(
            alert, make_result()
        )

    if state == "UNCERTAIN":
        ledger.finish(
            alert,
            make_result("QUARANTINE_UNCONFIRMED"),
        )

    second = dict(alert)
    second["event_id"] = (
        "87654321-4321-4321-8321-cba987654321"
    )

    with pytest.raises(
        ResponderError,
        match="ledger_exclusive_execution_blocked",
    ):
        ledger.reserve(second, exclusive=True)

    assert ledger.inspect(
        second["event_id"]
    ) is None

    assert ledger.inspect(
        alert["event_id"]
    )["state"] == state


def test_exclusive_reservation_survives_restart(ledger):
    alert = make_alert()

    ledger.reserve(alert, exclusive=True)

    restarted = ExecutionLedger(ledger.path)

    second = dict(alert)
    second["event_id"] = (
        "87654321-4321-4321-8321-cba987654321"
    )

    with pytest.raises(
        ResponderError,
        match="ledger_exclusive_execution_blocked",
    ):
        restarted.reserve(second, exclusive=True)


def test_exclusive_reservation_preserves_legacy_behavior(ledger):
    first = make_alert()

    second = dict(first)
    second["event_id"] = (
        "87654321-4321-4321-8321-cba987654321"
    )

    ledger.reserve(first)
    ledger.reserve(second)

    assert ledger.inspect(first["event_id"])
    assert ledger.inspect(second["event_id"])


def _exclusive_reservation_worker(path, event_id, gate, results):
    ledger = ExecutionLedger(path)

    alert = make_alert()
    alert["event_id"] = event_id

    if not gate.wait(15):
        results.put("gate_timeout")
        return

    try:
        ledger.reserve(alert, exclusive=True)
        results.put("ACCEPTED")
    except ResponderError as exc:
        results.put(str(exc))


def test_exclusive_reservation_concurrent_distinct_events(ledger):
    import multiprocessing
    from uuid import uuid4

    context = multiprocessing.get_context("spawn")

    gate = context.Event()
    results = context.Queue()

    processes = [
        context.Process(
            target=_exclusive_reservation_worker,
            args=(
                str(ledger.path),
                str(uuid4()),
                gate,
                results,
            ),
        )
        for _ in range(4)
    ]

    try:
        for process in processes:
            process.start()

        gate.set()

        outcomes = [
            results.get(timeout=20)
            for _ in processes
        ]

        for process in processes:
            process.join(timeout=10)
            assert process.exitcode == 0

        assert outcomes.count("ACCEPTED") == 1

        assert outcomes.count(
            "ledger_exclusive_execution_blocked"
        ) == 3

    finally:
        for process in processes:
            if process.is_alive():
                process.terminate()
                process.join()
