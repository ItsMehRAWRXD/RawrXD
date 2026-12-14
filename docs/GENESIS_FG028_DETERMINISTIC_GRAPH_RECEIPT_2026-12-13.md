# Genesis FG028 — Deterministic source-graph export

Date: 2026-12-13  
Branch: `codex/reap-convergence`

The restored source graph now exports live caller/callee edges in stable sorted order, providing reproducible graph evidence independent of unordered-memory iteration order.

## Acceptance

- Restored the mixed corpus through RAMF v3.
- Exported the expected MASM edge in canonical form.
- Preserved scope and tombstone filtering.
- Full relevant regression: 22/22 PASS.

## Disposition

`FG028_DETERMINISTIC_GRAPH_EXPORT=PASS`  
`FG028_REPRODUCIBLE_SOURCE_EVIDENCE=PASS`  
`FG028_REGRESSION=PASS`

This certifies deterministic export for the implemented source relationship records, not complete repository graph coverage.
