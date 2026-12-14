# Genesis FG053 — Single-buffer RAMF restoration

Date: 2026-12-14  
Branch: `codex/reap-convergence`

FG053 removes the duplicate full-image restoration allocation. Native RAMF v3 now reads fixed 1 MiB chunks directly into one `std::byte` image buffer, eliminating the prior complete `std::vector<char>` plus copied `std::vector<std::byte>` pair.

## Acceptance

- Single full-image restoration buffer: PASS
- Fixed 1 MiB chunked input preserved: PASS
- Short-read and file-size checks preserved: PASS
- Integrity and transactional promotion preserved: PASS
- Large-capacity restore regression: PASS
- Full relevant regression: 40/40 PASS
- MSVC Release build: PASS

## Disposition

```ini
FG053_DUPLICATE_RESTORE_BUFFER=REMOVED
FG053_CHUNK_BYTES=1048576
FG053_REGRESSION=40_OF_40_PASS
```

This removes the duplicate image copy, but the complete file remains materialized in one buffer; bounded streaming deserialization remains open.
