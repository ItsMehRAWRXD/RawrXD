# Genesis FG046 — 2,000,000-record RAMF capacity

Date: 2026-12-14  
Branch: `codex/reap-convergence`

FG046 extended the dynamic RAMF v3 campaign to 2,000,000 persisted memory records and 1,000,000 tombstones. An independent reader restored the full population and preserved active-record filtering for the exercised scope.

## Acceptance

- 2,000,000 records persisted: PASS
- 1,000,000 records tombstoned: PASS
- 2,000,000 records restored: PASS
- Active filtering after restore: PASS
- Targeted capacity test: PASS (119.27 s)
- Relevant native regression: 37/37 PASS (238.33 s)
- MSVC Release build of `agentic_memory_system_smoke`: PASS

## Disposition

```ini
FG046_DYNAMIC_CAPACITY_2000000=PASS
FG046_1000000_TOMBSTONE_RESTORE=PASS
FG046_REGRESSION=37_OF_37_PASS
```

This certifies the tested 2,000,000-record population and does not claim unlimited capacity, production residency certification, or unrestricted performance scaling.
