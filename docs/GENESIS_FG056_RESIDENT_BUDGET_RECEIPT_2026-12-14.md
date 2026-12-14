# Genesis FG056 — RAMF resident-memory admission budget

Date: 2026-12-14  
Branch: `codex/reap-convergence`

FG056 adds a configurable resident-memory admission check for RAMF v3 restoration. On Windows, the reader measures the current process working set and rejects an image before allocation when the configured resident budget cannot accommodate the image. The budget can be disabled for compatibility.

## Acceptance

- Resident-budget rejection before image allocation: PASS
- Disabled-budget restoration: PASS
- Existing image-size budget preserved: PASS
- Large-capacity restoration regression: PASS
- Full relevant regression: 44/44 PASS
- MSVC Release build: PASS

## Disposition

```ini
FG056_RAMF_RESIDENT_BUDGET=PASS
FG056_PREALLOCATION_ADMISSION=PASS
FG056_REGRESSION=44_OF_44_PASS
```

This is an admission guard based on the process working set at restore time; it is not a complete dynamic residency manager or eviction system.
