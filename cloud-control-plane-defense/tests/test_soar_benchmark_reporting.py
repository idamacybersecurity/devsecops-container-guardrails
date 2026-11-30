from scripts.benchmark_soar_10_runs import build_report


def test_report_distinguishes_completed_interrupted_and_unstarted_runs():
    results = [
        {"run": 1, "status": "PASS"},
        {"run": 2, "status": "FAIL"},
        {"run": 3, "status": "INTERRUPTED"},
    ]

    report = build_report("INTERRUPTED", results)

    assert report["runs_requested"] == 10
    assert report["runs_attempted"] == 3
    assert report["runs_completed"] == 2
    assert report["runs_passed"] == 1
    assert report["runs_failed"] == 1
    assert report["runs_interrupted"] == 1
    assert report["runs_not_started"] == 7


def test_preflight_report_has_no_attempted_or_completed_runs():
    report = build_report("PREFLIGHT_OK", [])

    assert report["runs_attempted"] == 0
    assert report["runs_completed"] == 0
    assert report["runs_passed"] == 0
    assert report["runs_failed"] == 0
    assert report["runs_interrupted"] == 0
    assert report["runs_not_started"] == 10


def test_interrupted_in_progress_run_is_recorded_once():
    from scripts.benchmark_soar_10_runs import record_interrupted_run

    results = [{"run": 1, "status": "PASS"}]
    current = {"run": 2, "status": "RUNNING"}

    returned = record_interrupted_run(
        results, current, KeyboardInterrupt()
    )

    assert returned is None
    assert len(results) == 2
    assert results[1] is current
    assert current["status"] == "INTERRUPTED"
    assert "KeyboardInterrupt" in current["error"]


def test_interruption_does_not_duplicate_an_already_recorded_run():
    from scripts.benchmark_soar_10_runs import record_interrupted_run

    current = {"run": 2, "status": "INTERRUPTED"}
    results = [current]

    record_interrupted_run(results, current, KeyboardInterrupt())

    assert len(results) == 1
