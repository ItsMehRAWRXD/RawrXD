# Genesis FG017 — Native MASM relationship learning

Date: 2026-12-13  
Branch: `codex/reap-convergence`

The source relationship learner now recognizes MASM `PROC` bodies and `call` instructions in addition to the existing C++ caller/callee grammar. Both relationship types share the production semantic-memory and RAMF v3 persistence path.

## Acceptance

- Learned C++ `boot -> add`.
- Learned MASM `Genesis_Boot -> Genesis_Init`.
- Persisted both relationships through RAMF v3.
- Restored and queried both edges.
- Full relevant regression: 19/19 PASS.

## Disposition

`FG017_MASM_RELATIONSHIP_LEARNING=PASS`  
`FG017_CROSS_LANGUAGE_PERSISTENCE=PASS`  
`FG017_REGRESSION=PASS`

This certifies the bounded C++/MASM relationship grammar exercised here, not complete cross-language call-graph resolution.
