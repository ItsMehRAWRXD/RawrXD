# Genesis FG029 — Cryptographic source-graph evidence

Date: 2026-12-13  
Branch: `codex/reap-convergence`

Deterministic source-graph exports are now hashed with the existing native MASM SHA-256 implementation. The digest is stable before and after RAMF v3 restoration.

## Acceptance

- Exported the restored mixed-language graph.
- Produced a canonical 64-character SHA-256 digest.
- Matched the digest against the pre-persistence graph.
- Full relevant regression: 22/22 PASS.

## Disposition

`FG029_GRAPH_SHA256=PASS`  
`FG029_REPRODUCIBLE_EVIDENCE=PASS`  
`FG029_REGRESSION=PASS`

This certifies graph-evidence hashing for the implemented source graph, not cryptographic authenticity against a trusted external authority.
