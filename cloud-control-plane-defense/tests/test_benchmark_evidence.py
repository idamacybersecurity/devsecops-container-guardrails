import json
import os

import pytest

from soar.benchmark_evidence import write_json_atomic


def test_write_json_atomic_creates_private_valid_json(tmp_path):
    destination = tmp_path / "nested" / "evidence.json"
    payload = {"runs_passed": 10, "results": [{"status": "PASS"}]}

    write_json_atomic(destination, payload)

    assert json.loads(destination.read_text()) == payload
    assert destination.stat().st_mode & 0o777 == 0o600
    assert list(destination.parent.glob("*.tmp")) == []


def test_write_json_atomic_replaces_existing_file(tmp_path):
    destination = tmp_path / "evidence.json"
    destination.write_text('{"old": true}\n')
    destination.chmod(0o644)

    payload = {"runs_failed": 1}
    write_json_atomic(destination, payload)

    assert json.loads(destination.read_text()) == payload
    assert destination.stat().st_mode & 0o777 == 0o600


def test_serialization_failure_preserves_existing_evidence(tmp_path):
    destination = tmp_path / "evidence.json"
    original = '{"previous": "evidence"}\n'
    destination.write_text(original)

    with pytest.raises(TypeError):
        write_json_atomic(destination, {"not_serializable": object()})

    assert destination.read_text() == original
    assert list(tmp_path.iterdir()) == [destination]


def test_write_json_atomic_leaves_no_temporary_file(tmp_path):
    destination = tmp_path / "evidence.json"

    write_json_atomic(destination, {"ok": True})

    assert destination.exists()
    assert not list(tmp_path.glob(".evidence.json.*.tmp"))
