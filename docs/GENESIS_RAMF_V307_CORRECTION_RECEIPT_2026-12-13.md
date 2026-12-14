# Genesis RAMF V307 correction receipt

Baseline: `d11674c73d17549ab962753396a1b91dc9ccd748`

The native MASM validator and C++ oracle were corrected and exercised against
the same expanded matrix.

| Case | C++ oracle | Native MASM |
| --- | --- | --- |
| Canonical non-overlapping image | PASS | PASS |
| Declared size differs from supplied length | REJECT | REJECT |
| Actual pairwise overlap | REJECT | REJECT |
| Valid empty section | PASS | PASS |
| Duplicate identifier | REJECT | REJECT |
| Misaligned section | REJECT | REJECT |
| Nonzero upper bits in 32-bit section count | REJECT | REJECT |

Build and runtime exit: `0`

Executable: `E:\reap-convergence-build\v307-fixes3\ramf_directory_validate_test.exe`

SHA-256: `0A6E4807EC1D79852BCA37D48163926D5D8CB5EFBFF2D128AB3854E4C80D89D4`

The MASM procedure uses Win64 unwind metadata for its saved `R12`. Canonical
section-specific record-width tables and authoritative CMake/CTest integration
remain open pending ABI definitions and the generic ASM configuration fix.
