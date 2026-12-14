# Genesis FG006 — integrity binding checkpoint

The convergence worktree now contains an authoritative v3 integrity verifier
and CTest target. It validates the v3 header and directory, section extents and
overlap, section CRC64 values, payload-record SHA-256 values through the native
MASM SHA-256 entry point, and normalized whole-image CRC64 before accepting an
image.

Acceptance executed on the Windows MSVC/ML64 build:

- `genesis_ramf_integrity_binding`: PASS, 1/1.
- Valid twelve-section v3 image: accepted.
- Single-byte section corruption: rejected with `section_crc_mismatch`.
- Null and malformed headers: rejected.

FG006 remains OPEN. The current whole-image normalization uses a temporary
buffer because the existing native CRC entry point is one-shot. A bounded
incremental CRC API is still required before claiming the complete FG006
contract, along with payload-record corruption, truncation, substitution,
transactional rollback, and independent cold-restart tests.
