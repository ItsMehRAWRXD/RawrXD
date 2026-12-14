# Genesis FG062 — Scope-partitioned postings and reclamation

## Source-bound acceptance receipt

Milestone: FG062  
Branch: `codex/reap-convergence`  
Date: 2026-12-14  
Toolchain: MSVC 2022 x64 Release, MASM, CMake/Ninja, Windows CTest

## Implementation

Added a derived scope-partitioned token posting map. Scoped retrieval obtains
candidate IDs from the requested scope partition rather than the global token
postings and then applies the authoritative semantic filters. Updating a
memory removes its old token postings before inserting new ones. Rebuilds after
deletion, pruning, consolidation, import, and restore reconstruct both global
and scope indexes from the current RAMF-derived records.

## Acceptance

Focused tests:

```text
5/5 PASS
```

Full applicable Windows Release regression:

```text
46/46 PASS
Total Test time = 297.46 sec
```

The suite includes retrieval parity, indexed retrieval, scope isolation,
supersession, lifecycle, native integrity, independent persistence, capacity
through 2,000,000 records, and memory-budget tests.

## Boundary

The posting maps remain disposable in-memory derived state. Persistent
disk-backed postings, page residency, and RAMF-only nonresident recovery are
not claimed by this milestone.
