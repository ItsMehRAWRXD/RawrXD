# Genesis FG070 — Immutable, fail-closed RAMF page leases

## Source-bound corrective receipt

Milestone: FG070  
Branch: `codex/reap-convergence`  
Date: 2026-12-14  
Toolchain: MSVC 2022 x64 Release, MASM, CMake/Ninja, Windows CTest

## Implementation

Page leases now expose immutable shared 4 KiB buffers. Acquisition rejects
zero-byte and invalid/overflowing page requests without publishing a lease.
Valid partial final pages remain supported through the explicit `validBytes`
field, with zero-initialized unused buffer space.

## Acceptance

Focused page tests:

```text
4/4 PASS
```

Full authoritative v3 Windows Release regression:

```text
47/47 PASS
Total Test time = 331.91 sec
```

## Boundary

This closes the inherited page-read/lease correctness gap. Physical registry
deduplication, Beaconism accounting, aggregate residency ceilings, eviction,
dirty-page write-back, and nonresident reasoning remain future work.
