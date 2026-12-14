# Genesis FG033 — Idempotent relationship learning

Date: 2026-12-13  
Branch: `codex/reap-convergence`

Caller/callee ingestion is now idempotent by scope, language, caller and callee. Re-ingesting the same C++ or MASM edge produces no duplicate graph memory while preserving distinct relationships.

## Acceptance

- Re-ingested the C++ `boot -> add` edge; second ingestion produced zero new records.
- Re-ingested the MASM `Genesis_Boot -> Genesis_Init` edge; second ingestion produced zero new records.
- Persisted and restored the canonical graph through RAMF v3.
- Full relevant regression: 24/24 PASS.

## Disposition

`FG033_RELATIONSHIP_DEDUPLICATION=PASS`  
`FG033_CANONICAL_GRAPH_PRESERVATION=PASS`  
`FG033_REGRESSION=PASS`

This certifies idempotence for the implemented relationship grammar, not complete semantic equivalence across arbitrary source forms.
