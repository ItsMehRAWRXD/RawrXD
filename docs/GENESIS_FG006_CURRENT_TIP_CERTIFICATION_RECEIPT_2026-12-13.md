# Genesis FG006 — current-tip integrated regression receipt

Tested revision: `edc63e4cae` plus the current worktree state before this
receipt commit. Configuration: MSVC x64 Release, ML64, CPU-only test path.

| Test | Result |
| --- | --- |
| Native RAMF integrity | PASS |
| Native MASM SHA-256 | PASS |
| RAMF v3 integrity binding | PASS |
| v3 independent writer | PASS |
| v3 independent reader | PASS |
| v3 rollback/restart campaign | PASS |
| v3 scope isolation | PASS |
| v3 semantic rejection | PASS |

Applicable current-tip CTest result: **8/8 PASS**, total test time 0.29 s.

This receipt confirms the integrated current-tip regression. It does not claim
that the prior 100-cycle campaign was rerun in this exact invocation, nor does
it promote the broader FG006 seal beyond the tested gates.
