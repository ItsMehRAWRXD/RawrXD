# Genesis FG018 — Cryptographic source provenance

Date: 2026-12-13  
Branch: `codex/reap-convergence`

Source-derived C++ and MASM records now bind to the existing native MASM SHA-256 implementation. Provenance is stored as a canonical 32-byte digest rendered as 64 hexadecimal characters and survives RAMF v3 persistence.

## Acceptance

- Source symbols and relationship records retained SHA-256 provenance metadata.
- Provenance remained present after cold restoration.
- Existing C++/MASM learning and relationship tests passed.
- Full relevant regression: 19/19 PASS, including native SHA-256, CRC64 and RAMF integrity binding.

## Disposition

`FG018_CRYPTOGRAPHIC_SOURCE_PROVENANCE=PASS`  
`FG018_COLD_RESTORE=PASS`  
`FG018_REGRESSION=PASS`

This certifies source fingerprint binding for the exercised ingestion path, not repository-wide provenance coverage.
