# Genesis FG058 — Direct indexed candidate traversal

## Source-bound acceptance receipt

Milestone: FG058  
Branch: `codex/reap-convergence`  
Date: 2026-12-14  
Toolchain: MSVC 2022 x64 Release, MASM, CMake/Ninja, Windows CTest

## Implementation

Associative search now traverses the token-index candidate IDs directly when
the query has indexed candidates. Tokenless and unknown-token queries retain
the exhaustive fallback required for compatibility. Candidate entries still
pass the existing substring, scope, tombstone and supersession filters.

## Acceptance

Focused retrieval and semantic regressions:

```text
5/5 PASS
```

Full applicable Windows Release regression:

```text
45/45 PASS
Total Test time = 324.26 sec
```

The regression includes native integrity, independent process persistence,
capacity campaigns through 2,000,000 records, budget checks, scope and source
tests, and indexed retrieval.

## Boundary

This milestone establishes direct in-memory candidate traversal. It does not
claim disk-backed postings, page-level residency, eviction, prefetching or
general-purpose intelligence; those remain later milestones.
