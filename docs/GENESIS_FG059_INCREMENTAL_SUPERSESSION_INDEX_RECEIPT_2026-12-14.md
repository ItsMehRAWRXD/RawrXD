# Genesis FG059 — Incremental supersession index

## Source-bound acceptance receipt

Milestone: FG059  
Branch: `codex/reap-convergence`  
Date: 2026-12-14  
Toolchain: MSVC 2022 x64 Release, MASM, CMake/Ninja, Windows CTest

## Implementation

The superseded-memory set is now maintained as a derived runtime index during
supersession and rebuilt from imported/restored RAMF records. Indexed and
fallback retrieval paths consult this set directly instead of reconstructing it
by scanning the complete memory population for every query. RAMF serialization
remains authoritative; the index is disposable and reconstructible.

## Acceptance

Focused semantic and retrieval tests:

```text
5/5 PASS
```

Full applicable Windows Release regression:

```text
45/45 PASS
Total Test time = 345.42 sec
```

The regression includes supersession, scope, lifecycle, native integrity,
independent-process persistence, capacity through 2,000,000 records, budgets,
and indexed retrieval.

## Boundary

This milestone removes the per-query supersession-set scan. It does not claim
posting-list persistence, disk-backed indexes, page residency, eviction,
prefetching or full RAMF-only nonresident execution.
