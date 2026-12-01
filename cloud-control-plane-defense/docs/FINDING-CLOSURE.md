# Finding closure (seven findings from the Phase 1 supervisor review)

| Fix | Finding | Commit | Evidence file | Status |
|---|---|---|---|---|
| 1 | Enforcement lag stated in the headline | `d5f34a4` | `evidence/results/autonomous/enforcement-lag-20261123.txt` | Closed |
| 2 | Is the ~5 s deny delay a fixed timer? | `c00699d`, `fe978ec`, `d69f0dd` | `evidence/results/native-eventtime/c00699d-fix2-timezero-poll-20261126T060133Z.json`; `evidence/results/bare-boto3-deny/stall_test_results.json` | Closed: delay attributed to the emulator; slow-call outliers (4 of 242) remain a stated limitation |
| 3 | Benchmark evidence lost when the gate fails | `f105cf3` | `evidence/runtime/soar-forced-failure-gate0.01-20261126.json` | Closed |
| 4 | Detector handling of failed API calls | `c15868f` | `tests/test_cloud_control_plane_defense.py` | Closed: failed calls classified as attempted, tests added |
| 5 | 10 clean Scenario 1 runs on committed code | `14a7b49`, `49c0c23`, `7c0feff` | `evidence/results/autonomous/sc1-49c0c23-20261124T014112Z.json` | Partly closed: 1 clean run on committed code, not 10. The harness grants the CI role a temporary attach permission. |
| 6 | Licence route | `c8c3143`, `7a491c2`, `d69f0dd` | `evidence/phase2/fix-6/iam-enforcement-control-pro-vs-hobby-20261126.txt` | Closed: 30-day Pro trial ending 17 December 2026, not a free tier |
| 7 | EC2 host row; red Container Build Validation | `eb72113`, `7a491c2` | GitHub Actions runs #82 and #88 | Closed |
