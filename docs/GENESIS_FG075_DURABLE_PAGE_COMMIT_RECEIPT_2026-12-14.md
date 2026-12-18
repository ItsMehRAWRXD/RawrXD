# Genesis FG075 durable page commit receipt

Status: PASS — atomic page replacement

## Production implementation

- Re-reads the authoritative page before commit and rejects stale transactions.
- Applies staged bytes to an isolated full-image copy.
- Recomputes the changed section CRC64 and RAMF file CRC64.
- Flushes the temporary image before replacement.
- Uses Windows `MoveFileExW` with replacement and write-through semantics.
- Leaves the original image intact when validation, writing or replacement fails.
- Existing leases retain their old bytes; new reads observe the committed page.

## Executed evidence

| Gate | Result |
| --- | --- |
| Durable commit and old/new reader isolation test | PASS |
| Full `agentic_memory_system_v3_` regression | 47/47 PASS |
| Native RAMF integrity, SHA-256 and integrity binding | 3/3 PASS |
| Release build of `agentic_memory_system_smoke` | PASS |

The v3 regression completed in 271.27 seconds; native integrity completed in 0.08 seconds. Tests ran from `E:/reap-convergence-build/fg005`.

## Boundary

This closes single-page durable commit and stale-generation rejection. Crash-interruption recovery, multi-page atomic transactions, dirty-page eviction and sustained residency stress remain open.
