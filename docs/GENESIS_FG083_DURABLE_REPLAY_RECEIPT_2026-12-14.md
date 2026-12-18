# Genesis FG083 durable replay receipt

Status: PASS — duplicate request rejection

## Production implementation

- Added `claimRamfV3RequestId` to the production memory API.
- Request claims are serialized through the canonical RAMF writer lock.
- Claimed IDs are persisted in a durable replay ledger adjacent to the authoritative RAMF image.
- Repeated request IDs are rejected across subsequent calls; distinct IDs are accepted.
- Empty IDs and missing authoritative RAMF images fail closed.

## Focused evidence

| Gate | Result |
| --- | --- |
| RAMF recovery and replay-guard tests | 2/2 PASS |
| Release build after CMake registration | PASS |

Focused tests ran from `E:/reap-convergence-build/fg005`.

## Boundary

This closes FG083 duplicate request rejection with durable replay metadata. Full cumulative regression remains deferred by campaign policy; request-ledger crash consistency and bounded ledger compaction remain later hardening work.
