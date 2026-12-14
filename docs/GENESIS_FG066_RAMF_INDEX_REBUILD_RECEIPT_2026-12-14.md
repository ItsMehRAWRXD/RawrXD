# Genesis FG066 — Bounded index reconstruction from RAMF

## Source-bound acceptance receipt

Milestone: FG066  
Branch: `codex/reap-convergence`  
Date: 2026-12-14  
Toolchain: MSVC 2022 x64 Release, MASM, CMake/Ninja, Windows CTest

## Implementation

Numeric handle maps and global/scope posting lists are derived exclusively
after RAMF import/restoration. Handles are assigned deterministically from
sorted canonical UUID identities; no handle or posting structure is persisted
as authoritative knowledge.

## Acceptance

The dedicated fixture creates 2,000 scoped records, persists them, destroys
the source object, restores from RAMF, and verifies exact identities in both
scope partitions.

```text
Focused tests: 4/4 PASS
Full applicable Windows Release regression: 47/47 PASS
Total Test time = 298.32 sec
```

## Boundary

This certifies rebuildable in-memory derived indexes after cold restoration.
It does not claim full-corpus RAM discard, disk-backed postings, page-level
residency, or RAMF-only recovery without a resident production object.
