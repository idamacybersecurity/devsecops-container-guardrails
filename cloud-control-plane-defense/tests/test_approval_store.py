"""Phase 4 durable approval storage security tests."""

import hashlib
import os
import stat

import pytest

from soar.approval_store import (
    ApprovalStore,
    MAX_APPROVAL_BYTES,
)
from soar.cloud_soar_responder import ResponderError
from soar.execution_ledger import canonical_json


def make_approval():
    return {
        "version": 1,
        "event_id": "12345678-1234-4234-8234-123456789abc",
        "event_fingerprint": "a" * 64,
        "containment_state_sha256": "b" * 64,
        "plan_sha256": "c" * 64,
    }


@pytest.fixture
def store(tmp_path):
    directory = tmp_path / "approvals"
    directory.mkdir(mode=0o700)

    return ApprovalStore(directory / "approval.json")


def test_save_and_load(store):
    approval = make_approval()
    digest = store.save(approval)

    assert store.load(digest) == approval


def test_digest_matches_canonical_record(store):
    approval = make_approval()
    expected = hashlib.sha256(
        canonical_json(approval).encode("utf-8")
    ).hexdigest()

    assert store.save(approval) == expected


def test_restart_preserves_approval(store):
    approval = make_approval()
    digest = store.save(approval)

    restarted = ApprovalStore(store.path)

    assert restarted.load(digest) == approval


def test_private_permissions(store):
    store.save(make_approval())

    assert stat.S_IMODE(
        store.path.stat().st_mode
    ) == 0o600

    assert stat.S_IMODE(
        store.path.parent.stat().st_mode
    ) == 0o700


def test_existing_approval_cannot_be_replaced(store):
    approval = make_approval()
    digest = store.save(approval)

    changed = dict(approval, version=2)

    with pytest.raises(
        ResponderError, match="approval_already_exists"
    ):
        store.save(changed)

    assert store.load(digest) == approval


def test_missing_approval_rejected(store):
    with pytest.raises(
        ResponderError, match="approval_storage_unavailable"
    ):
        store.load("a" * 64)


def test_wrong_digest_rejected(store):
    store.save(make_approval())

    with pytest.raises(
        ResponderError,
        match="approval_confirmation_digest_mismatch",
    ):
        store.load("f" * 64)


@pytest.mark.parametrize("digest", [
    None,
    "",
    "invalid",
    "A" * 64,
    "a" * 63,
    "a" * 65,
    "g" * 64,
])
def test_invalid_confirmation_digest_rejected(store, digest):
    with pytest.raises(
        ResponderError,
        match="approval_confirmation_digest_invalid",
    ):
        store.load(digest)


def test_modified_record_rejected(store):
    digest = store.save(make_approval())

    changed = dict(make_approval(), version=2)

    store.path.write_text(
        canonical_json(changed), encoding="utf-8"
    )

    with pytest.raises(
        ResponderError,
        match="approval_confirmation_digest_mismatch",
    ):
        store.load(digest)


@pytest.mark.parametrize("mode", [
    0o644,
    0o666,
    0o640,
])
def test_insecure_file_permissions_rejected(store, mode):
    digest = store.save(make_approval())
    store.path.chmod(mode)

    with pytest.raises(
        ResponderError,
        match="approval_file_security_invalid",
    ):
        store.load(digest)


@pytest.mark.parametrize("mode", [
    0o755,
    0o770,
    0o777,
])
def test_insecure_directory_rejected(store, mode):
    digest = store.save(make_approval())
    store.path.parent.chmod(mode)

    with pytest.raises(
        ResponderError,
        match="approval_directory_permissions_invalid",
    ):
        store.load(digest)


def test_symlink_file_rejected(store):
    digest = store.save(make_approval())

    original = store.path.with_name("original.json")
    store.path.rename(original)
    store.path.symlink_to(original)

    with pytest.raises(ResponderError):
        store.load(digest)


def test_symlink_directory_rejected(store, tmp_path):
    digest = store.save(make_approval())

    alias = tmp_path / "alias"
    alias.symlink_to(
        store.path.parent, target_is_directory=True
    )

    redirected = ApprovalStore(alias / store.path.name)

    with pytest.raises(
        ResponderError,
        match="approval_directory_unavailable",
    ):
        redirected.load(digest)


def test_hardlink_rejected(store):
    digest = store.save(make_approval())

    os.link(
        store.path,
        store.path.with_name("hardlink.json"),
    )

    with pytest.raises(
        ResponderError,
        match="approval_file_security_invalid",
    ):
        store.load(digest)


def test_fifo_rejected_without_blocking(store):
    os.mkfifo(store.path, 0o600)

    with pytest.raises(
        ResponderError,
        match="approval_file_security_invalid",
    ):
        store.load("a" * 64)


@pytest.mark.parametrize("payload", [
    b"{invalid",
    b"[]",
    b'{"version": 1}',
    b'{"version":1,"version":2}',
    b'{"value":NaN}',
])
def test_corrupt_or_noncanonical_record_rejected(
    store, payload
):
    store.path.write_bytes(payload)
    store.path.chmod(0o600)

    digest = hashlib.sha256(payload).hexdigest()

    with pytest.raises(
        ResponderError,
        match="approval_record_corrupt",
    ):
        store.load(digest)


def test_empty_record_rejected(store):
    store.path.touch(mode=0o600)

    with pytest.raises(
        ResponderError,
        match="approval_file_size_invalid",
    ):
        store.load(hashlib.sha256(b"").hexdigest())


def test_oversized_record_rejected_on_save(store):
    approval = {"data": "x" * MAX_APPROVAL_BYTES}

    with pytest.raises(
        ResponderError,
        match="approval_file_size_invalid",
    ):
        store.save(approval)

    assert not store.path.exists()


def test_oversized_record_rejected_on_load(store):
    payload = b"x" * (MAX_APPROVAL_BYTES + 1)

    store.path.write_bytes(payload)
    store.path.chmod(0o600)

    with pytest.raises(
        ResponderError,
        match="approval_file_size_invalid",
    ):
        store.load(hashlib.sha256(payload).hexdigest())


@pytest.mark.parametrize("invalid", [
    None,
    [],
    "",
    123,
])
def test_invalid_approval_rejected_on_save(store, invalid):
    with pytest.raises(
        ResponderError,
        match="approval_record_invalid",
    ):
        store.save(invalid)


def test_serialization_failure_rejected(store):
    with pytest.raises(
        ResponderError,
        match="approval_serialization_failed",
    ):
        store.save({"value": float("nan")})


def test_partial_write_blocks_replacement(store):
    store.path.write_bytes(b'{"version":')
    store.path.chmod(0o600)

    with pytest.raises(
        ResponderError, match="approval_already_exists"
    ):
        store.save(make_approval())

    assert store.path.read_bytes() == b'{"version":'


def test_fsync_failure_not_reported_as_success(
    store, monkeypatch
):
    def fail_fsync(fd):
        raise OSError("simulated disk failure")

    monkeypatch.setattr(os, "fsync", fail_fsync)

    with pytest.raises(
        ResponderError,
        match="approval_persistence_failed",
    ):
        store.save(make_approval())


def test_file_and_directory_fsync(store, monkeypatch):
    original = os.fsync
    calls = []

    def record_fsync(fd):
        calls.append(os.fstat(fd).st_mode)
        return original(fd)

    monkeypatch.setattr(os, "fsync", record_fsync)

    store.save(make_approval())

    assert len(calls) == 2
    assert stat.S_ISREG(calls[0])
    assert stat.S_ISDIR(calls[1])
