import random

from scripts.phase3_detection_quality import (
    BENIGN_CASES,
    EVENTS_PER_BENIGN_CASE,
    SEED,
    benign_templates,
    score,
    security_alert_counts,
    security_alert_types,
)


def test_exact_alert_counts_include_type_and_multiplicity():
    expected = {"iam_privilege_escalation": 1}
    exact = [
        {"severity": "HIGH", "detection_type": "iam_privilege_escalation"}
    ]
    assert security_alert_counts(exact) == expected
    assert security_alert_counts(exact + [
        {"severity": "CRITICAL", "detection_type": "defense_evasion"}
    ]) != expected
    assert security_alert_counts(exact * 2) != expected


def test_info_alerts_are_excluded():
    alerts = [
        {"severity": "INFO", "detection_type": "role_assumption"},
        {"severity": "HIGH", "detection_type": "iam_privilege_escalation"},
    ]
    assert security_alert_counts(alerts) == {
        "iam_privilege_escalation": 1
    }


def test_metric_calculations():
    result = score(4, 2, 1, 93)
    assert result["precision"] == 4 / 6
    assert result["recall"] == 4 / 5
    assert result["false_positive_rate"] == 2 / 95


def test_zero_denominators_return_none():
    result = score(0, 0, 0, 0)
    assert result["precision"] is None
    assert result["recall"] is None
    assert result["false_positive_rate"] is None


def test_benign_generation_is_deterministic():
    first = random.Random(SEED)
    second = random.Random(SEED)
    generated_first = [
        benign_templates(first, i) for i in range(20)
    ]
    generated_second = [
        benign_templates(second, i) for i in range(20)
    ]
    assert generated_first == generated_second


def test_benign_workload_diversity_and_secret_read_limit():
    rng = random.Random(SEED)
    signatures = set()
    operations = set()

    for index in range(BENIGN_CASES):
        _, sequence = benign_templates(rng, index)
        assert len(sequence) == EVENTS_PER_BENIGN_CASE
        assert sum(name == "GetSecretValue" for name, _, _ in sequence) <= 1
        signatures.add(tuple((name, source) for name, source, _ in sequence))
        operations.update(name for name, _, _ in sequence)

    assert len(signatures) >= 990
    assert len(operations) == 15


def test_detection_types_count_once_per_sequence():
    alerts = [
        {"severity": "HIGH", "detection_type": "iam_privilege_escalation"},
        {"severity": "HIGH", "detection_type": "iam_privilege_escalation"},
        {"severity": "CRITICAL", "detection_type": "defense_evasion"},
        {"severity": "INFO", "detection_type": "role_assumption"},
    ]
    assert security_alert_types(alerts) == {
        "iam_privilege_escalation",
        "defense_evasion",
    }
