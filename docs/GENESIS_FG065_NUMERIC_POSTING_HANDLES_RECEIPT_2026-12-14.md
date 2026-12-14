# Genesis FG065 — Numeric posting handles

## Source-bound acceptance receipt

Milestone: FG065  
Branch: `codex/reap-convergence`  
Date: 2026-12-14  
Toolchain: MSVC 2022 x64 Release, MASM, CMake/Ninja, Windows CTest

## Implementation

Associative global and scope-partitioned postings now store 32-bit runtime
handles instead of repeated UUID strings. Canonical UUID identities remain in
RAMF-backed memory records. Handle maps are derived state, rebuilt
deterministically from sorted canonical IDs after import/restoration, and never
persisted as authoritative knowledge.

## Acceptance

Focused retrieval and lifecycle tests:

```text
5/5 PASS
```

Full applicable Windows Release regression:

```text
46/46 PASS
Total Test time = 275.01 sec
```

The regression includes indexed/exhaustive parity, scope isolation,
supersession, native persistence, integrity, budgets, and capacity through
2,000,000 records.

## Boundary

This establishes numeric runtime posting handles but does not claim a measured
whole-process memory reduction, persistent disk-backed postings, delta-coded
segments, or nonresident RAMF execution.
