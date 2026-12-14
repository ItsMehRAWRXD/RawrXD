# Genesis FG060 — Derived index coherence

## Source-bound acceptance receipt

Milestone: FG060  
Branch: `codex/reap-convergence`  
Date: 2026-12-14  
Toolchain: MSVC 2022 x64 Release, MASM, CMake/Ninja, Windows CTest

## Implementation

Derived keyword and supersession indexes are rebuilt after deletion, pruning,
consolidation, import, and RAMF restoration. Supersession filtering therefore
cannot retain references to removed superseding records. The indexes remain
reconstructible from the authoritative in-memory representation hydrated from
RAMF; they are not an independent knowledge source.

## Acceptance

Focused lifecycle and retrieval tests:

```text
4/4 PASS
```

Full applicable Windows Release regression:

```text
45/45 PASS
Total Test time = 316.62 sec
```

The regression includes native integrity, process persistence, supersession,
scope, lifecycle, capacity through 2,000,000 records, budget checks, and
indexed retrieval.

## Boundary

This closes derived-index coherence for the current resident implementation.
It does not claim disk-backed postings, page-level nonresident execution,
continuous residency enforcement, or complete RAMF-only recovery without a
resident production object.
