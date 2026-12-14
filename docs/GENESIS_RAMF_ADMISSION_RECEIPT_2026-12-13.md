# Genesis RAMF native admission receipt

## D15 — integrated native validation

Source revision before this receipt: `6cd77e754d6a91e7a6301d2ae148d813913b9730`

The D15 harness links the existing native MASM header validator and the staged
directory diagnostic object. It exercises a complete 704-byte v3-shaped image
with twelve nonempty descriptors, then verifies fail-closed behavior for an
unsupported version and a duplicate section identifier.

| Check | Result |
| --- | --- |
| MASM assembly | exit `0` |
| C++ compilation | exit `0` |
| Native link | exit `0` |
| Canonical image admission | PASS |
| Unsupported-version rejection | PASS |
| Duplicate-ID rejection | PASS |
| Runtime exit | `0` |
| Executable size | `110080` bytes |
| Executable SHA-256 | `DF7D52F6EDD1F15B1EF9C18D911E5AD9F3FFDC2D09C3E55A58DB50CC11DAE5DE` |

Build output: `E:\reap-convergence-build\d15\ramf_admission_test.exe`

This closes the integrated diagnostic D15 harness. It does not claim V308
payload integrity or native writer/reader persistence; those remain open.
