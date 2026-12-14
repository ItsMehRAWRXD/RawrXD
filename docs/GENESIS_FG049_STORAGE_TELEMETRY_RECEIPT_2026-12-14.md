# Genesis FG049 — RAMF serialized storage telemetry

Date: 2026-12-14  
Branch: `codex/reap-convergence`

FG049 measured the native RAMF v3 image produced by a 100,000-record workload with 50,000 tombstones, then restored it independently and verified the declared population.

## Acceptance

- 100,000 records persisted: PASS
- 50,000 tombstones persisted: PASS
- Independent restore: PASS
- Serialized RAMF image: **42,379,648 bytes**
- Serialized bytes per record: **423.796**
- Targeted storage telemetry regression: 6/6 PASS
- Relevant native regression: 40/40 PASS
- MSVC Release build: PASS

## Disposition

```ini
FG049_RAMF_IMAGE_BYTES=42379648
FG049_BYTES_PER_RECORD=423.796
FG049_STORAGE_TELEMETRY=PASS
FG049_REGRESSION=40_OF_40_PASS
```

This is a measurement of the specified workload and format contents; it is not a universal overhead bound or a production storage-budget guarantee.
