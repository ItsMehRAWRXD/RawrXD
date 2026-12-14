# Genesis FG054 — RAMF restore image-size budget

Date: 2026-12-14  
Branch: `codex/reap-convergence`

FG054 adds a configurable native RAMF v3 restore-image budget. The budget is checked against the file size before image allocation; oversized images fail closed, while an image at the configured limit remains restorable.

## Acceptance

- Oversized image rejected before allocation: PASS
- Exact-limit image accepted: PASS
- Budget reset preserves existing behavior: PASS
- Large-capacity restoration regression: PASS
- Full relevant regression: 41/41 PASS
- MSVC Release build: PASS

## Disposition

```ini
FG054_RAMF_IMAGE_BUDGET=PASS
FG054_PREALLOCATION_REJECTION=PASS
FG054_REGRESSION=41_OF_41_PASS
```

The default budget is unlimited (`0`) for compatibility. Production deployments can set an explicit limit; this is not yet a complete physical-residency manager.
