# Genesis FG035 — Dynamic tombstone capacity

Date: 2026-12-14  
Branch: `codex/reap-convergence`

Dynamic RAMF v3 layout now supports tombstone populations beyond the former two-record ceiling while preserving logical forgetting semantics.

## Acceptance

- Persisted 20 records with 10 tombstones.
- Restored all 20 records.
- Restored search returned exactly the 10 active records.
- Forgotten records remained excluded after restoration.
- Full relevant regression: 26/26 PASS.

## Disposition

`FG035_DYNAMIC_TOMBSTONE_CAPACITY=PASS`  
`FG035_FORGETTING_PERSISTENCE=PASS`  
`FG035_REGRESSION=PASS`

This certifies the tested dynamic tombstone population, not unlimited storage capacity.
