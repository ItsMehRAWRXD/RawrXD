# Genesis FG036 — Dynamic capacity stress

Date: 2026-12-14  
Branch: `codex/reap-convergence`

RAMF v3 dynamic layout now passes a materially larger population campaign with 100 records and 50 tombstones.

## Acceptance

- Persisted 100 semantic records.
- Tombstoned 50 records.
- Restored all 100 records.
- Returned exactly the 50 active records, with the test query limited to ten results.
- Full relevant regression: 27/27 PASS.

## Disposition

`FG036_DYNAMIC_CAPACITY_STRESS=PASS`  
`FG036_100_RECORD_PERSISTENCE=PASS`  
`FG036_50_TOMBSTONE_RESTORE=PASS`  
`FG036_REGRESSION=PASS`

This certifies the tested 100-record population, not unlimited capacity or production residency certification.
