# Genesis FG055 — Independent large-process RAMF restoration

Date: 2026-12-14  
Branch: `codex/reap-convergence`

FG055 adds an authoritative CTest writer/reader fixture in which one OS process creates and persists 100,000 records with 50,000 tombstones, terminates, and a separate process restores the RAMF v3 image.

## Acceptance

- Independent writer process: PASS
- Writer persisted 100,000 records: PASS
- Writer persisted 50,000 tombstones: PASS
- Independent reader process: PASS
- Restored population count: PASS
- Active post-restart identity query: PASS
- Tombstoned post-restart identity exclusion: PASS
- Full relevant regression: 43/43 PASS
- MSVC Release build: PASS

## Disposition

```ini
FG055_INDEPENDENT_LARGE_PROCESS_WRITER=PASS
FG055_INDEPENDENT_LARGE_PROCESS_READER=PASS
FG055_REGRESSION=43_OF_43_PASS
```

This certifies the tested two-process lifecycle at 100,000 records; it does not claim arbitrary-scale process restoration or bounded residency.
