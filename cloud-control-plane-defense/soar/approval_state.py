"""Deterministic Phase 4 containment-state fingerprints."""

import hashlib

from soar.cloud_soar_responder import ResponderError
from soar.execution_ledger import canonical_json


def containment_state_fingerprint(snapshot):
    """Hash the containment-relevant state without mutating it."""

    if not isinstance(snapshot, dict):
        raise ResponderError("approval_snapshot_invalid")

    principal = snapshot.get("principal")
    policies = snapshot.get("policies")
    keys = snapshot.get("access_keys")

    if (
        not isinstance(principal, dict)
        or principal.get("type") != "user"
        or not isinstance(principal.get("arn"), str)
        or not principal["arn"]
        or not isinstance(principal.get("name"), str)
        or not principal["name"]
    ):
        raise ResponderError("approval_principal_invalid")

    if not isinstance(policies, dict) or len(policies) != 2:
        raise ResponderError("approval_policies_invalid")

    for name, policy in policies.items():
        if (
            not isinstance(name, str)
            or not name
            or not isinstance(policy, dict)
            or type(policy.get("existed")) is not bool
            or "document" not in policy
        ):
            raise ResponderError("approval_policy_invalid")

        if policy["existed"]:
            if not isinstance(policy["document"], dict):
                raise ResponderError("approval_policy_document_invalid")
        elif policy["document"] is not None:
            raise ResponderError("approval_policy_state_inconsistent")

    if not isinstance(keys, list):
        raise ResponderError("approval_access_keys_invalid")

    normalized_keys = []
    seen = set()

    for key in keys:
        if not isinstance(key, dict):
            raise ResponderError("approval_access_key_invalid")

        key_id = key.get("access_key_id")
        status = key.get("status")

        if (
            not isinstance(key_id, str)
            or not key_id
            or status not in ("Active", "Inactive")
            or key_id in seen
        ):
            raise ResponderError("approval_access_key_invalid")

        seen.add(key_id)

        normalized_keys.append({
            "access_key_id": key_id,
            "status": status,
        })

    state = {
        "version": 1,
        "principal": principal,
        "policies": policies,
        "access_keys": sorted(
            normalized_keys,
            key=lambda key: key["access_key_id"],
        ),
    }

    try:
        return hashlib.sha256(
            canonical_json(state).encode("utf-8")
        ).hexdigest()
    except (TypeError, ValueError) as exc:
        raise ResponderError(
            "approval_state_serialization_failed"
        ) from exc
