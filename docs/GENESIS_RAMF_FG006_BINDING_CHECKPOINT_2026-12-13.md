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

The checkpoint now includes a native MASM incremental CRC64 context with
virtual-zero normalization for the header checksum field. Chunked known-answer
processing and the complete three-test integrity set pass:

- `genesis_ramf_integrity`: PASS.
- `genesis_ramf_sha256_native`: PASS.
- `genesis_ramf_integrity_binding`: PASS.

The binding harness now also exercises all 1,472 byte positions in the
canonical image, every truncation length from zero through the final byte, and
an overflowing declared file size. All malformed variants are rejected while
the unmodified image remains accepted.

The fixture also contains a real payload record and native SHA-256 digest. The
digest is mutated, then the section CRC and outer CRC are recomputed; the
verifier still rejects the image specifically as a payload-digest mismatch.

FG006 remains OPEN for transactional rollback and independent cold restart.
