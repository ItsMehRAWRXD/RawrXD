# Genesis FG010 — Contradiction-safe learned reasoning

Date: 2026-12-13  
Branch: `codex/reap-convergence`

The production evaluator now detects incompatible learned outcomes for the same entity/type/region inference and abstains rather than selecting an arbitrary result.

## Acceptance

- Learned mineral, location and two conflicting heated-property relations from an empty store.
- Rejected unsupported synthesis with an explicit evidence-grounded abstention.
- Persisted the contradictory graph through native RAMF v3.
- Restored it and reproduced the same abstention after cold restoration.
- Full relevant regression: 12/12 PASS, including native CRC64, MASM SHA-256, RAMF binding, persistence, adaptive correction, paraphrase and contradiction tests.

## Disposition

`FG010_CONTRADICTION_DETECTION=PASS`  
`FG010_SAFE_ABSTENTION=PASS`  
`FG010_COLD_RESTORE=PASS`

This is bounded contradiction handling over the certified relational grammar, not a claim of unrestricted semantic reasoning.
