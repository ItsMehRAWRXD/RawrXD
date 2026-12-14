# Genesis FG034 — Dynamic RAMF v3 capacity

Date: 2026-12-14  
Branch: `codex/reap-convergence`

RAMF v3 section offsets now derive from actual scope, generation, tombstone and payload-record sizes. The former fixed 12-memory/two-tombstone admission ceiling is removed; sections are aligned and laid out without overlap before integrity binding.

## Acceptance

- Persisted 20 semantic records in one RAMF v3 image.
- Restored all 20 records successfully.
- Preserved scoped retrieval after restoration.
- Existing rollback, graph, reasoning and integrity tests remained passing.
- Full relevant regression: 25/25 PASS.

## Disposition

`FG034_DYNAMIC_RAMF_CAPACITY=PASS`  
`FG034_OVER_12_RECORD_PERSISTENCE=PASS`  
`FG034_REGRESSION=PASS`

This certifies dynamic layout for the exercised record population; it does not yet establish unlimited capacity or production-scale residency targets.
