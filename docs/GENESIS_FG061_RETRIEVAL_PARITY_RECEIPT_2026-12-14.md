# Genesis FG061 — Indexed/exhaustive retrieval parity

## Source-bound acceptance receipt

Milestone: FG061  
Branch: `codex/reap-convergence`  
Date: 2026-12-14  
Toolchain: MSVC 2022 x64 Release, MASM, CMake/Ninja, Windows CTest

## Implementation

Added an explicit exhaustive retrieval path for differential validation while
keeping indexed retrieval as the production path. Both paths apply identical
active, tombstone, supersession, scope, substring, relevance ordering, and
limit semantics.

## Acceptance

Focused tests:

```text
4/4 PASS
```

The parity fixture compares indexed and exhaustive results for ordinary,
superseded, forgotten, scoped, unknown-token, and restored queries.

Full applicable Windows Release regression:

```text
46/46 PASS
Total Test time = 291.88 sec
```

## Boundary

The exhaustive path is a verification oracle, not a replacement production
engine. Disk-backed postings, page residency, and nonresident RAMF recovery
remain future milestones.
