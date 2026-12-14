# Genesis FG062 — Corrective retrieval routing

## Source-bound corrective receipt

Milestone: FG062 corrective revision  
Branch: `codex/reap-convergence`  
Date: 2026-12-14  
Toolchain: MSVC 2022 x64 Release, MASM, CMake/Ninja, Windows CTest

## Correction

Unscoped `searchMemories()` now selects candidates from the global token
posting map. Scoped `searchMemoriesInScope()` now selects candidates from the
scope-partitioned posting map. Both retain authoritative record filtering for
scope, tombstones, supersession, and substring matching.

The differential fixture additionally verifies distinct global versus scoped
results and confirms that updating a record removes its obsolete postings.

## Acceptance

Focused tests:

```text
5/5 PASS
```

Fresh Release build completed successfully.

Full applicable Windows Release regression:

```text
46/46 PASS
Total Test time = 428.72 sec
```

## Boundary

This corrective revision closes the FG062 routing defect. Derived postings
remain reconstructible runtime state; disk-backed indexes and nonresident
RAMF-only recovery remain future milestones.
