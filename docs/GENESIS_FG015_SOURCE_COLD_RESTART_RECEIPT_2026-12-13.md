# Genesis FG015 — Independent source-learning cold restart

Date: 2026-12-13  
Branch: `codex/reap-convergence`

## Acceptance

The source-learning writer process ingested a C++ function and a MASM procedure into the production memory system and persisted them through native RAMF v3. A separate reader process started with an empty memory store, restored the image, and found both source-derived symbols in the original scope.

- `agentic_memory_system_v3_source`: PASS
- `agentic_memory_system_v3_source_writer`: PASS
- `agentic_memory_system_v3_source_reader`: PASS
- Full relevant regression: 18/18 PASS

## Disposition

`FG015_SOURCE_WRITER_PROCESS=PASS`  
`FG015_SOURCE_READER_PROCESS=PASS`  
`FG015_INDEPENDENT_COLD_RESTART=PASS`

This certifies independent-process persistence for the bounded C++/MASM symbol-learning path, not complete repository-scale source understanding.
