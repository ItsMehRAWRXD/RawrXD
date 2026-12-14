# Genesis FG026 — Depth-bounded source reasoning

Date: 2026-12-13  
Branch: `codex/reap-convergence`

The source graph evaluator now enforces traversal depth. Direct callees are returned at depth one, transitive callees at depth two, and no unbounded expansion occurs.

## Acceptance

- Learned `alpha -> beta -> gamma`.
- Restored the chain through RAMF v3.
- Depth one returned only `beta`.
- Depth two returned `beta` and `gamma`.
- Full relevant regression: 22/22 PASS.

## Disposition

`FG026_DEPTH_BOUNDED_REASONING=PASS`  
`FG026_TRANSITIVE_SOURCE_QUERY=PASS`  
`FG026_REGRESSION=PASS`

This certifies bounded transitive traversal, not unrestricted program analysis.
