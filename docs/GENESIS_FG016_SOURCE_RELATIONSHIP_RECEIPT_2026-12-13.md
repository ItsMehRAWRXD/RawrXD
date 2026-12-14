# Genesis FG016 — Source caller/callee relationship learning

Date: 2026-12-13  
Branch: `codex/reap-convergence`

The existing source-learning path now extracts supported C++ caller→callee edges from function bodies and stores them as scoped semantic records with language and source fingerprint metadata.

## Acceptance

- Learned C++ symbols and the `boot -> add` relationship.
- Persisted the relationship through native RAMF v3.
- Restored it and queried the relationship in a fresh memory object.
- Full relevant regression: 19/19 PASS, including all prior persistence, reasoning, isolation, adaptation and native integrity tests.

## Disposition

`FG016_SOURCE_RELATIONSHIP_LEARNING=PASS`  
`FG016_RAMF_RESTORATION=PASS`  
`FG016_REGRESSION=PASS`

This certifies the bounded C++ relationship grammar exercised here, not complete compiler-grade call-graph analysis.
