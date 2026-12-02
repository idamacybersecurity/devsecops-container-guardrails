# Finding closure (seven findings from the Phase 1 supervisor review)

| Fix | Finding | Commit | Evidence file | Status |
|---|---|---|---|---|
| 1 | Enforcement lag stated in the headline | `d5f34a4` | `evidence/results/autonomous/enforcement-lag-20261123.txt` | Closed |
| 2 | Is the ~5 s deny delay a fixed timer? | `c00699d`, `fe978ec`, `d69f0dd` | `evidence/results/native-eventtime/c00699d-fix2-timezero-poll-20261126T060133Z.json`; `evidence/results/bare-boto3-deny/stall_test_results.json` | Closed: delay attributed to the emulator; slow-call outliers (4 of 242) remain a stated limitation |
| 3 | Benchmark evidence lost when the gate fails | `f105cf3` | `evidence/runtime/soar-forced-failure-gate0.01-20261126.json` | Closed |
| 4 | Detector handling of failed API calls | `c15868f` | `tests/test_cloud_control_plane_defense.py` | Closed: failed calls classified as attempted, tests added |
| 5 | Ten clean Scenario 1 runs on committed code | e2a9e6f, 0329777, a0a4b28 | `evidence/results/autonomous/sc1-e2a9e6f-20261202T130003Z.json` and the nine companion records dated 2 Dec 2026 | Closed: 10/10 committed records verified; mean event-to-verified 4.833s, median 4.873s. Emulator limitation: already-issued sessions remain usable; see README and report for qualification. |
| 6 | Licence route | `c8c3143`, `7a491c2`, `d69f0dd` | `evidence/phase2/fix-6/iam-enforcement-control-pro-vs-hobby-20261126.txt` | Closed: 30-day Pro trial ending 17 December 2026, not a free tier |
| 7 | EC2 host row; red Container Build Validation | `eb72113`, `7a491c2` | GitHub Actions runs #82 and #88 | Closed |
