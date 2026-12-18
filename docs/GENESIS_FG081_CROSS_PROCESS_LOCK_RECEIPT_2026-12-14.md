# Genesis FG081 cross-process lock receipt

Status: PASS — OS-backed writer ownership

## Production implementation

- Durable commits acquire an exclusive companion lock file using Windows `CreateFileW` with zero sharing.
- Recovery acquires the same lock before validating or cleaning temporary state.
- Transactions receive unique `.fg081.<identity>.tmp` candidate names.
- The process-local commit mutex remains in place for same-process serialization.
- Process termination releases the OS lock through handle closure by the operating system.

## Executed evidence

| Gate | Result |
| --- | --- |
| Page read and lease lifecycle tests | 2/2 PASS |
| Full `agentic_memory_system_v3_` regression | 47/47 PASS |
| Native RAMF integrity, SHA-256 and integrity binding | 3/3 PASS |
| Release build of `agentic_memory_system_smoke` | PASS |

The v3 regression completed in 274.56 seconds; native integrity completed in 0.08 seconds. Tests ran from `E:/reap-convergence-build/fg005`.

## Boundary

This closes the production OS-backed ownership primitive. A dedicated multi-process writer contention executable and repeated kill/restart campaign remain open and should be added before claiming full independent-process certification.
