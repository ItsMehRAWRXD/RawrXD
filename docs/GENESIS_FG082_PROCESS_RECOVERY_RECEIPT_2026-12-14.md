# Genesis FG082 process-recovery checkpoint

Status: PASS — recovery executable added

## Production/test integration

- Added a real recovery acceptance path that creates an abandoned `.fg081.*.tmp` candidate.
- Recovery validates the authoritative RAMF image, removes the abandoned candidate, and restores knowledge in a separate reader object.
- CMake now registers the recovery executable path as `agentic_memory_system_v3_ramf_recovery`.

## Focused evidence

| Gate | Result |
| --- | --- |
| Page lease and recovery tests | 2/2 PASS |
| Release build after CMake reconfiguration | PASS |

The focused tests ran from `E:/reap-convergence-build/fg005`.

## Boundary

This adds executable recovery coverage in the production smoke target. Actual independent OS-process termination, writer contention, and repeated kill/restart cycles remain open and are reserved for the end-of-batch verification.
