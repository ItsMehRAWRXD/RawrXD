# Genesis FG064 — Compact associative postings

## Source-bound acceptance receipt

Milestone: FG064  
Branch: `codex/reap-convergence`  
Date: 2026-12-14  
Toolchain: MSVC 2022 x64 Release, MASM, CMake/Ninja, Windows CTest

## Implementation

String posting sets were replaced by compact vector posting lists. Mutation
paths append and reclaim IDs without per-entry hash nodes; authoritative rebuilds
sort and deduplicate postings. Global and scope-partitioned postings remain
derived runtime state, while RAMF records remain authoritative.

## Acceptance

Focused retrieval and lifecycle tests:

```text
5/5 PASS
```

The two-million-record campaign completed in 215.57 seconds after correcting
an initial quadratic sorted-insertion implementation. The final applicable
Windows Release regression completed:

```text
46/46 PASS
Total Test time = 356.75 sec
```

## Boundary

This milestone changes posting representation and preserves retrieval parity,
scope isolation, reclamation, persistence and deterministic ranking. It does
not claim a measured whole-process memory reduction, disk-backed postings,
delta encoding, or nonresident RAMF execution.
