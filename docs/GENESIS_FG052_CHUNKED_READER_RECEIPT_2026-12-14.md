# Genesis FG052 — Chunked RAMF restoration input

Date: 2026-12-14  
Branch: `codex/reap-convergence`

FG052 changes native RAMF v3 restoration to read persisted images through a fixed 1 MiB input buffer with explicit file-size and short-read checks before integrity validation and candidate promotion.

## Acceptance

- Fixed-size chunked file input: PASS
- File-size and short-read checks: PASS
- Native integrity and candidate promotion preserved: PASS
- Large-capacity restoration regression: PASS
- Full relevant regression: 40/40 PASS
- MSVC Release build: PASS

## Disposition

```ini
FG052_CHUNKED_RAMF_INPUT=PASS
FG052_CHUNK_BYTES=1048576
FG052_REGRESSION=40_OF_40_PASS
```

This bounds restoration I/O buffering. The current implementation still materializes the complete validated image for parsing; full streaming deserialization remains open.
