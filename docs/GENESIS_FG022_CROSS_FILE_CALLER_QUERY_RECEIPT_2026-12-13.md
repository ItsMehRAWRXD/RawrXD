# Genesis FG022 — Cross-file caller retrieval

Date: 2026-12-13  
Branch: `codex/reap-convergence`

The shared source graph now retrieves callers for a learned callee across the persisted mixed-language corpus. Results remain scope-bound and exclude tombstoned records.

## Acceptance

- Restored the mixed C++/MASM corpus from RAMF v3.
- Retrieved `Genesis_Boot` as the caller of `Genesis_Init`.
- Returned no result for an unknown callee.
- Full relevant regression: 20/20 PASS.

## Disposition

`FG022_CROSS_FILE_RELATION_QUERY=PASS`  
`FG022_SCOPE_BOUND_RETRIEVAL=PASS`  
`FG022_REGRESSION=PASS`

This certifies bounded caller retrieval over the learned relationship graph, not complete repository-wide call-graph analysis.
