# Genesis FG027 — Grounded source-path explanation

Date: 2026-12-13  
Branch: `codex/reap-convergence`

The restored source graph now synthesizes a bounded explanation of an actual learned path and abstains when the requested path exceeds the permitted depth.

## Acceptance

- Restored `alpha -> beta -> gamma` from RAMF v3.
- Generated `alpha -> beta -> gamma` at depth two.
- Abstained at depth one, where the target was not directly reachable.
- Full relevant regression: 22/22 PASS.

## Disposition

`FG027_GROUNDED_PATH_EXPLANATION=PASS`  
`FG027_DEPTH_ENFORCEMENT=PASS`  
`FG027_REGRESSION=PASS`

This certifies bounded grounded path explanation, not unrestricted program reasoning.
