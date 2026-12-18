# Genesis FG081 recovery-discovery receipt

Status: PASS — unique temporary-image discovery

## Production correction

- Recovery now acquires the canonical RAMF writer lock before inspecting candidate files.
- Abandoned `.fg081.*.tmp` images are discovered by authoritative filename prefix and removed only after the RAMF generation section validates.
- The legacy `.fg075.tmp` name remains handled for backward compatibility.
- Canonical lock identity prevents equivalent relative and absolute paths from using different writer locks.

## Executed evidence

| Gate | Result |
| --- | --- |
| Page-read and lease lifecycle tests | 2/2 PASS |
| Full `agentic_memory_system_v3_` regression | 47/47 PASS |
| Native RAMF integrity, SHA-256 and integrity binding | 3/3 PASS |
| Release build of `agentic_memory_system_smoke` | PASS |

The v3 regression completed in 264.85 seconds; native integrity completed in 0.09 seconds. Tests ran from `E:/reap-convergence-build/fg005`.

## Boundary

This closes the published FG081 temporary-name mismatch. A dedicated independent-process contention and kill/restart harness remains required for full FG081/FG082 certification.
