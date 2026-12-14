# Genesis FG064 — Corrective posting reclamation

## Source-bound corrective receipt

Milestone: FG064 corrective revision  
Branch: `codex/reap-convergence`  
Date: 2026-12-14  
Toolchain: MSVC 2022 x64 Release, MASM, CMake/Ninja, Windows CTest

## Correction

Compact postings are append-ordered vectors during mutation. Their removal
path now uses unsorted-safe erase/remove rather than `lower_bound`, which would
be invalid for appended UUID order and could leave obsolete postings behind.
Authoritative rebuilds continue to sort and deduplicate the compact vectors.

## Acceptance

Focused retrieval and lifecycle tests:

```text
5/5 PASS
```

Full applicable Windows Release regression:

```text
46/46 PASS
Total Test time = 317.60 sec
```

The two-million-record campaign and indexed/exhaustive parity tests both pass.

## Boundary

This closes the FG064 reclamation defect. The posting identifiers remain
string IDs; numeric handles, delta encoding, disk persistence, and measured
whole-process memory reduction remain future work.
