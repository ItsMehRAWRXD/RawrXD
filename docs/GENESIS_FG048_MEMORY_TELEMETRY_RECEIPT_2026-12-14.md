# Genesis FG048 — RAMF peak working-set telemetry

Date: 2026-12-14  
Branch: `codex/reap-convergence`

FG048 added native Windows process telemetry to the RAMF capacity campaign. The 100,000-record workload persisted and independently restored 50,000 tombstoned records, while recording the process peak working set.

## Acceptance

- 100,000 records persisted: PASS
- 50,000 tombstones persisted: PASS
- Independent restore: PASS
- Peak working set: **400,859,136 bytes** (~382.4 MiB)
- Targeted telemetry regression: 7/7 PASS
- Relevant native regression: 39/39 PASS
- MSVC Release build: PASS

## Disposition

```ini
FG048_PEAK_WORKING_SET_BYTES=400859136
FG048_CAPACITY_TELEMETRY=PASS
FG048_REGRESSION=39_OF_39_PASS
```

The measurement is for this Windows process and workload; it is not a universal memory budget, residency guarantee, or production-wide performance claim.
