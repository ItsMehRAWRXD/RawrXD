# Genesis FG067 — Direct RAMF section addressability

## Source-bound acceptance receipt

Milestone: FG067  
Branch: `codex/reap-convergence`  
Date: 2026-12-14  
Toolchain: MSVC 2022 x64 Release, MASM, CMake/Ninja, Windows CTest

## Implementation

Added a bounded `readRamfV3Section` primitive. It validates the v3 header,
directory geometry, file size, section identity, offset, and requested range,
then reads only the requested section bytes from the RAMF file. It does not
restore the full memory population or materialize the complete image.

## Acceptance

Focused tests:

```text
3/3 PASS
```

The fixture writes a native v3 image and reads a generation section range
directly from disk. RAMF index reconstruction and retrieval parity also pass.

Applicable v3 regression:

```text
45/45 PASS
Total Test time = 296.33 sec
```

Native integrity regressions:

```text
3/3 PASS
```

## Boundary

This establishes bounded direct section access. It does not yet implement
page-level record mapping, disk-backed postings, eviction, or complete
nonresident intelligence execution.
