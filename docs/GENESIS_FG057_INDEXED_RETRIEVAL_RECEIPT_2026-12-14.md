# Genesis FG057 — Indexed associative retrieval

## Source-bound acceptance receipt

Milestone: FG057  
Branch: `codex/reap-convergence`  
Date: 2026-12-14  
Toolchain: MSVC 2022 x64 Release, MASM, CMake/Ninja, Windows CTest

## Implementation

The production memory system now maintains an in-memory token-to-memory-id
index for associative retrieval. Search uses the index to narrow candidates,
then retains the existing scope, tombstone, supersession and substring checks
as correctness filters. The index is updated for new and updated memories,
rebuilt after import/restoration, and does not change the persisted RAMF ABI.

## Acceptance

Focused tests:

```text
agentic_memory_system_v3_resident_budget  PASS
agentic_memory_system_v3_indexed_retrieval PASS
2/2 PASS
```

The indexed retrieval fixture persists 1,001 records, restores them, verifies
the indexed query returns the exact target identity, then tombstones that
identity and verifies it is excluded from retrieval.

Full applicable regression:

```text
45/45 PASS
Total Test time = 352.30 sec
```

The full regression includes the native RAMF integrity suites, independent
writer/reader tests, capacity campaigns through 2,000,000 records, telemetry,
image and resident-memory budgets, and indexed retrieval.

## Boundary

This milestone establishes an in-memory associative index. It does not claim
disk-backed indexing, bounded total residency, predictive prefetching or
general-purpose intelligence. Those remain subsequent milestones.
