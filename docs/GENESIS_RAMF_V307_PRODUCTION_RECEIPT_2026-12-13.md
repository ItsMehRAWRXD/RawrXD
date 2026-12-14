# Genesis RAMF V307 production admission receipt

Revision under test: `8263e3a06c2928c79e33f392aeda039807f85704`

This checkpoint adds the standalone `Genesis_RamfValidateDirectory` API. It
does not dispatch through the diagnostic stage selector. The validator checks
the v3 header geometry, directory bounds, checked unsigned-64-bit extents,
section identifiers, duplicate IDs, empty-section semantics, record geometry,
64-byte alignment, and all unique pairwise overlaps.

| Acceptance | Result |
| --- | --- |
| C++ compilation | exit `0` |
| Native x64 link | exit `0` |
| Canonical 12-section admission | PASS |
| Pairwise overlap rejection | PASS |
| Duplicate identifier rejection | PASS |
| Misalignment rejection | PASS |
| Invalid-header rejection | PASS |
| Runtime exit | `0` |
| Executable size | `111104` bytes |
| Executable SHA-256 | `1D1A9F35086F95A010CC443FF36BB6C14F23FBE89D95322F6AE55DC8F16556B0` |

Build output:
`E:\reap-convergence-build\v307-production\ramf_directory_validate_test.exe`

The validator is read-only and preserves the existing diagnostic traversal.
V308 payload CRC64/SHA-256 integrity and native persistence remain open.
