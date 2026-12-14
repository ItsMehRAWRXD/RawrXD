# Genesis FG032 — Idempotent source learning

Date: 2026-12-13  
Branch: `codex/reap-convergence`

Source symbol ingestion is now idempotent within a scope and language. Re-ingesting an existing symbol does not create a duplicate memory record, while RAMF v3 persistence retains the single canonical record.

## Acceptance

- Ingested the same C++ source twice.
- First ingestion produced one symbol; second produced zero new records.
- Scoped query returned exactly one record before and after restoration.
- Full relevant regression: 24/24 PASS.

## Disposition

`FG032_SOURCE_DEDUPLICATION=PASS`  
`FG032_CANONICAL_RECORD_PRESERVATION=PASS`  
`FG032_REGRESSION=PASS`

This certifies idempotence for the implemented source-symbol grammar, not complete semantic duplicate detection.
