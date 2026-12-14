# Genesis FG031 — Graph validation at RAMF promotion

Date: 2026-12-13  
Branch: `codex/reap-convergence`

Native RAMF restoration now validates source-graph endpoint ownership before candidate promotion. A structurally and cryptographically valid image containing a dangling caller/callee edge is rejected while pre-existing live knowledge remains intact.

## Acceptance

- Constructed a checksummed dangling-edge image.
- Rejected it during production restore.
- Preserved the existing live state.
- Corrected existing cycle/depth fixtures to include endpoint symbols.
- Full relevant regression: 23/23 PASS.

## Disposition

`FG031_GRAPH_PROMOTION_VALIDATION=PASS`  
`FG031_DANGLING_EDGE_REJECTION=PASS`  
`FG031_LIVE_STATE_PRESERVATION=PASS`  
`FG031_REGRESSION=PASS`

This certifies promotion-time validation for the implemented source graph, not complete repository-wide static analysis.
