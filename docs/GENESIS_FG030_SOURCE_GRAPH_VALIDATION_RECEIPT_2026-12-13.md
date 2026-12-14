# Genesis FG030 — Source-graph semantic validation

Date: 2026-12-13  
Branch: `codex/reap-convergence`

The production source graph now validates that every live caller/callee edge resolves to symbol records with matching language and scope. Dangling relationship records are rejected before graph use.

## Acceptance

- Learned C++ and MASM symbol records.
- Learned a MASM caller/callee edge.
- Validated endpoint ownership before persistence.
- Restored through RAMF v3 and revalidated the graph.
- Full relevant regression: 22/22 PASS.

## Disposition

`FG030_SOURCE_GRAPH_VALIDATION=PASS`  
`FG030_ENDPOINT_INTEGRITY=PASS`  
`FG030_REGRESSION=PASS`

This certifies semantic endpoint validation for the implemented graph records, not complete static-analysis coverage.
