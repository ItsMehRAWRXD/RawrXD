# Genesis FG077 generation-aware recovery receipt

Status: PASS — stale cache invalidation and interrupted-image cleanup

## Production implementation

- Cached page reuse now compares the authoritative page bytes before returning a lease.
- A committed page therefore invalidates an older cached generation while existing leases retain their historical bytes.
- Added cleanup for abandoned `.fg075.tmp` images while preserving the authoritative RAMF file.
- Recovery remains fail-closed when the authoritative image is absent or filesystem operations fail.

## Executed evidence

| Gate | Result |
| --- | --- |
| Page lease and write-back focused test | PASS |
| Full `agentic_memory_system_v3_` regression | 47/47 PASS |
| Native RAMF integrity, SHA-256 and integrity binding | 3/3 PASS |
| Release build of `agentic_memory_system_smoke` | PASS |

The v3 regression completed in 270.60 seconds; native integrity completed in 0.08 seconds. Tests ran from `E:/reap-convergence-build/fg005`.

## Boundary

This closes source-level generation-aware cache invalidation and abandoned-image cleanup. Independent OS-process kill/restart orchestration and power-loss durability remain open.
