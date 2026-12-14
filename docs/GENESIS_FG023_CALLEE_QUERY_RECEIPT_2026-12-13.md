# Genesis FG023 — Cross-file callee retrieval

Date: 2026-12-13  
Branch: `codex/reap-convergence`

The shared source graph now retrieves callees for a learned caller from restored mixed-language records. Unknown callers return no evidence, and tombstoned or out-of-scope records remain excluded.

## Acceptance

- Restored the mixed C++/MASM corpus through RAMF v3.
- Retrieved `Genesis_Init` for caller `Genesis_Boot`.
- Returned no result for an unknown caller.
- Full relevant regression: 20/20 PASS.

## Disposition

`FG023_CROSS_FILE_CALLEE_QUERY=PASS`  
`FG023_SCOPE_BOUND_RETRIEVAL=PASS`  
`FG023_REGRESSION=PASS`

This certifies bounded callee retrieval over the learned relationship graph, not complete repository-wide call-graph analysis.
