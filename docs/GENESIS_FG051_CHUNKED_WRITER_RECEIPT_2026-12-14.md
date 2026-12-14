# Genesis FG051 — Chunked RAMF serialization output

Date: 2026-12-14  
Branch: `codex/reap-convergence`

FG051 changes the native RAMF v3 persistence output path to write serialized images in fixed 1 MiB chunks before atomic replacement. Checked arithmetic and native integrity binding remain unchanged.

## Acceptance

- Fixed-size chunked file output: PASS
- Atomic replacement preserved: PASS
- Native integrity regression: PASS
- Large-capacity persistence regression: PASS
- Full relevant regression: 40/40 PASS
- MSVC Release build: PASS

## Disposition

```ini
FG051_CHUNKED_RAMF_OUTPUT=PASS
FG051_CHUNK_BYTES=1048576
FG051_REGRESSION=40_OF_40_PASS
```

This milestone bounds file-write buffering. The current implementation still materializes the complete serialized image before writing; full O(1)-auxiliary-memory image construction remains open.
