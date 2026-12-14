# Genesis FG063 — Deterministic ranking and top-K parity

## Source-bound acceptance receipt

Milestone: FG063  
Branch: `codex/reap-convergence`  
Date: 2026-12-14  
Toolchain: MSVC 2022 x64 Release, MASM, CMake/Ninja, Windows CTest

## Implementation

Retrieval ordering now sorts by descending relevance and then by stable memory
identity for equal scores. The same ordering is used by indexed, exhaustive,
and scoped retrieval paths, making limited top-K results deterministic across
repeated calls and restoration.

## Acceptance

Focused tests:

```text
5/5 PASS
```

The differential fixture compares exact top-K identities, not only counts,
and verifies repeatability after indexed retrieval and cold restoration.

Full applicable Windows Release regression:

```text
46/46 PASS
Total Test time = 479.99 sec
```

## Boundary

This establishes deterministic ranking for the current in-memory retrieval
paths. Compact postings, disk persistence, nonresident page execution, and
semantic ranking beyond the existing relevance score remain future work.
