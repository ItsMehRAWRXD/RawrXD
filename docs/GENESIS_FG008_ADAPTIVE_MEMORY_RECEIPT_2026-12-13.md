# Genesis FG008 — Adaptive correction and persistent forgetting

Date: 2026-12-13  
Branch: `codex/reap-convergence`

## Acceptance

`agentic_memory_system_v3_adaptive`: PASS.

The production memory system learned an original scoped fact, created a generation-qualified replacement through `supersedeMemory`, excluded the obsolete generation from recall, tombstoned the replacement, persisted native RAMF v3, restored into a fresh process object, and verified that neither obsolete nor forgotten knowledge resurfaced.

Regression coverage:

- v3 memory lifecycle tests: 8/8 PASS, including writer, reader, rollback campaign, scope isolation, semantic rejection, full lifecycle, learned reasoning and adaptive correction.
- native integrity tests: 3/3 PASS for CRC64, MASM SHA-256 and RAMF binding.

## Disposition

`FG008_ADAPTIVE_CORRECTION=PASS`  
`FG008_PERSISTENT_FORGETTING=PASS`  
`FG008_COLD_RESTORE=PASS`

This milestone certifies bounded production-memory adaptation and forgetting. It does not claim unrestricted language understanding.
