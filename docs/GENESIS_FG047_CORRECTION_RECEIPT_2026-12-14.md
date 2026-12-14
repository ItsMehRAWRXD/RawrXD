# Genesis FG047 correction — exact multi-scope tombstone matrix

Date: 2026-12-14  
Branch: `codex/reap-convergence`

The original FG047 fixture tombstoned only 10,000 records because it stepped through every fourth record. This correction tombstones the first 40,000 records, producing exactly 10,000 tombstones in each of the four scopes.

The corrected test verifies every tombstoned identity is absent after restoration, every remaining active identity is present in its owning scope, and a known active identity is isolated from another scope.

```ini
FG047_CORRECTED_TOMBSTONES=40000
FG047_TOMBSTONES_PER_SCOPE=10000
FG047_EXACT_IDENTITY_MATRIX=PASS
FG047_SCOPE_ISOLATION=PASS
```

The earlier FG047 receipt is superseded by this correction for tombstone distribution. The capacity result remains 100,000 persisted records.
