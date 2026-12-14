# Genesis FG025 — Cycle-safe source graph traversal

Date: 2026-12-13  
Branch: `codex/reap-convergence`

The source graph traversal now handles recursive relationships with visited-node tracking. Cyclic C++ call edges terminate deterministically and return each reachable symbol once after RAMF v3 restoration.

## Acceptance

- Learned the cycle `alpha -> beta -> alpha`.
- Persisted and restored the graph through RAMF v3.
- Traversed from `alpha` with a bounded depth of eight without looping.
- Returned exactly one reachable symbol, `beta`.
- Full relevant regression: 21/21 PASS.

## Disposition

`FG025_CYCLE_SAFE_TRAVERSAL=PASS`  
`FG025_DETERMINISTIC_REACHABILITY=PASS`  
`FG025_REGRESSION=PASS`

This certifies cycle-safe bounded graph traversal, not complete static-analysis soundness.
