# Genesis FG007 — Learned compositional reasoning

Date: 2026-12-13  
Branch: `codex/reap-convergence`

## Implementation

The authoritative `AgenticMemorySystem` now accepts a bounded natural-language fact grammar for typed concepts, locations and conditional properties. Learned relations are stored as ordinary semantic memories and therefore use the existing native RAMF v3 writer, integrity validation and candidate promotion path.

The reasoning path derives a result by joining the learned `is_a`, `located_in` and `heated_property` relations. It returns an explicit abstention when the required evidence is absent.

## Acceptance

Revision-bound test: `agentic_memory_system_v3_reasoning` — PASS.

The test starts empty, learns:

- a dax is a mineral;
- minerals in Zorin glow when heated;
- dax is found in Zorin.

It persists and restores through RAMF v3, answers the held-out heated-dax question as `glow`, and abstains for an unknown zorb. No answer string is inserted during persistence or restoration.

Regression tests:

- `agentic_memory_system_v3_writer`, `reader`, `campaign`, `scope`, `semantic`, `full_lifecycle`: 7/7 PASS
- `genesis_ramf_integrity`, `sha256_native`, `integrity_binding`: 3/3 PASS

## Disposition

`FG007_LEARNED_RELATIONAL_REASONING=PASS`  
`COLD_RESTORE_REASONING=PASS`  
`UNKNOWN_FACT_ABSTENTION=PASS`

This is bounded learned relational reasoning, not unrestricted general intelligence. The parser and evaluator intentionally cover the certified grammar only.
