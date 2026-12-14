# Genesis FG044 — 500,000-record RAMF capacity

Date: 2026-12-14  
Branch: `codex/reap-convergence`

FG044 extended the dynamic RAMF v3 campaign to 500,000 persisted memory records and 250,000 tombstones. An independent reader restored the full population and preserved active-record filtering for the exercised scope.

## Acceptance

- 500,000 records persisted: PASS
- 250,000 records tombstoned: PASS
- 500,000 records restored: PASS
- Active filtering after restore: PASS
- Targeted capacity campaign: 11/11 PASS
- Relevant native regression: 35/35 PASS
- MSVC Release build of `agentic_memory_system_smoke`: PASS

## Disposition

```ini
FG044_DYNAMIC_CAPACITY_500000=PASS
FG044_250000_TOMBSTONE_RESTORE=PASS
FG044_REGRESSION=35_OF_35_PASS
```

This certifies the tested 500,000-record population and does not claim unlimited capacity, production residency certification, or unrestricted performance scaling.
