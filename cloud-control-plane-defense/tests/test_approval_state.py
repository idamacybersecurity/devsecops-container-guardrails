"""Phase 4 containment approval state regression tests."""

import copy
import re

import pytest

from soar.approval_state import containment_state_fingerprint
from soar.cloud_soar_responder import ResponderError


def make_snapshot():
    return {
        "principal": {
            "type": "user",
            "name": "phase4-test-target",
            "arn": (
                "arn:aws:iam::610287664222:"
                "user/phase4-test-target"
            ),
        },
        "policies": {
            "CCPDQuarantineDenyAll": {
                "existed": False,
                "document": None,
            },
            "AWSRevokeOlderSessions": {
                "existed": False,
                "document": None,
            },
        },
        "access_keys": [
            {
                "access_key_id": "AKIATEST000000000001",
                "status": "Active",
            },
            {
                "access_key_id": "AKIATEST000000000002",
                "status": "Inactive",
            },
        ],
    }


def fingerprint(snapshot):
    return containment_state_fingerprint(snapshot)


def test_valid_fingerprint():
    result = fingerprint(make_snapshot())
    assert re.fullmatch(r"[0-9a-f]{64}", result)


def test_deterministic_fingerprint():
    assert fingerprint(make_snapshot()) == fingerprint(
        make_snapshot()
    )


def test_dictionary_order_independent():
    original = make_snapshot()
    reordered = dict(reversed(list(original.items())))
    reordered["policies"] = dict(
        reversed(list(original["policies"].items()))
    )

    assert fingerprint(original) == fingerprint(reordered)


def test_access_key_order_independent():
    original = make_snapshot()
    changed = copy.deepcopy(original)
    changed["access_keys"].reverse()

    assert fingerprint(original) == fingerprint(changed)


def test_input_not_mutated():
    original = make_snapshot()
    before = copy.deepcopy(original)

    fingerprint(original)

    assert original == before


@pytest.mark.parametrize("change", [
    "key_identity",
    "key_status",
    "key_removed",
    "key_added",
    "principal_arn",
    "principal_name",
    "policy_created",
    "policy_document",
])
def test_state_change_invalidates_fingerprint(change):
    original = make_snapshot()

    if change == "policy_document":
        original["policies"]["CCPDQuarantineDenyAll"] = {
            "existed": True,
            "document": {"Version": "2012-10-17", "Statement": []},
        }

    changed = copy.deepcopy(original)

    if change == "key_identity":
        changed["access_keys"][0]["access_key_id"] = (
            "AKIATEST000000000003"
        )
    elif change == "key_status":
        changed["access_keys"][0]["status"] = "Inactive"
    elif change == "key_removed":
        changed["access_keys"].pop()
    elif change == "key_added":
        changed["access_keys"].append({
            "access_key_id": "AKIATEST000000000003",
            "status": "Active",
        })
    elif change == "principal_arn":
        changed["principal"]["arn"] += "-replacement"
    elif change == "principal_name":
        changed["principal"]["name"] += "-replacement"
    elif change == "policy_created":
        changed["policies"]["CCPDQuarantineDenyAll"] = {
            "existed": True,
            "document": {"Version": "2012-10-17", "Statement": []},
        }
    elif change == "policy_document":
        changed["policies"]["CCPDQuarantineDenyAll"][
            "document"
        ]["Statement"].append({
            "Effect": "Deny",
            "Action": "*",
            "Resource": "*",
        })

    assert fingerprint(original) != fingerprint(changed)


@pytest.mark.parametrize("invalid", [
    None,
    [],
    "",
    123,
    {},
])
def test_invalid_snapshot_rejected(invalid):
    with pytest.raises(ResponderError):
        fingerprint(invalid)


@pytest.mark.parametrize("change", [
    "missing_principal",
    "wrong_principal_type",
    "missing_arn",
    "missing_name",
    "missing_policies",
    "missing_policy",
    "invalid_existed",
    "missing_document",
    "inconsistent_policy",
    "invalid_policy_document",
    "missing_keys",
    "invalid_key_status",
    "duplicate_key",
    "missing_key_id",
])
def test_invalid_state_rejected(change):
    snapshot = make_snapshot()
    policy = snapshot["policies"]["CCPDQuarantineDenyAll"]

    if change == "missing_principal":
        snapshot.pop("principal")
    elif change == "wrong_principal_type":
        snapshot["principal"]["type"] = "role"
    elif change == "missing_arn":
        snapshot["principal"].pop("arn")
    elif change == "missing_name":
        snapshot["principal"].pop("name")
    elif change == "missing_policies":
        snapshot.pop("policies")
    elif change == "missing_policy":
        snapshot["policies"].pop("AWSRevokeOlderSessions")
    elif change == "invalid_existed":
        policy["existed"] = "false"
    elif change == "missing_document":
        policy.pop("document")
    elif change == "inconsistent_policy":
        policy["document"] = {}
    elif change == "invalid_policy_document":
        policy["existed"] = True
        policy["document"] = "invalid"
    elif change == "missing_keys":
        snapshot.pop("access_keys")
    elif change == "invalid_key_status":
        snapshot["access_keys"][0]["status"] = "Unknown"
    elif change == "duplicate_key":
        snapshot["access_keys"].append(
            copy.deepcopy(snapshot["access_keys"][0])
        )
    elif change == "missing_key_id":
        snapshot["access_keys"][0].pop("access_key_id")

    with pytest.raises(ResponderError):
        fingerprint(snapshot)


def test_empty_access_key_inventory_supported():
    snapshot = make_snapshot()
    snapshot["access_keys"] = []

    assert re.fullmatch(r"[0-9a-f]{64}", fingerprint(snapshot))
