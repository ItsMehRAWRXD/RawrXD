# Genesis FG069 — Reference-counted RAMF page leases

## Source-bound acceptance receipt

Milestone: FG069  
Branch: `codex/reap-convergence`  
Date: 2026-12-14  
Toolchain: MSVC 2022 x64 Release, MASM, CMake/Ninja, Windows CTest

## Implementation

Added `RamfPageLease`, a copy-safe shared owner for bounded 4 KiB RAMF page
buffers. Lease copies share one page allocation and valid-byte count; releasing
copies decrements ownership automatically. Invalid page acquisition fails
without creating a lease.

## Acceptance

Focused lease tests:

```text
2/2 PASS
```

The fixture verifies one owner, two shared owners, release back to one owner,
and final release.

Full authoritative v3 Windows Release regression:

```text
47/47 PASS
Total Test time = 307.48 sec
```

## Boundary

This establishes reference-counted page ownership over direct RAMF reads. It
does not yet implement eviction policy, Beaconism accounting, dirty-page write
back, or complete nonresident reasoning.
