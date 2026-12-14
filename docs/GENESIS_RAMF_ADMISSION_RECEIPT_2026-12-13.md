# Genesis RAMF native admission receipt

## D15 — integrated native validation

Source revision before this receipt: `6cd77e754d6a91e7a6301d2ae148d813913b9730`

The corrected D15 harness links the existing native MASM header validator and
the staged directory diagnostic object. It exercises a complete 1408-byte
v3-shaped image with twelve nonempty, 64-byte-aligned, non-overlapping
descriptors. It also verifies fail-closed behavior for an unsupported version,
a duplicate section identifier, and an actual pairwise range collision.

| Check | Result |
| --- | --- |
| MASM assembly | exit `0` |
| C++ compilation | exit `0` |
| Native link | exit `0` |
| Canonical non-overlapping image admission | PASS |
| Unsupported-version rejection | PASS |
| Duplicate-ID rejection | PASS |
| Pairwise overlap rejection | PASS |
| Diagnostic executable exit | `0` |
| Runtime exit | `0` |
| Executable size | `110080` bytes |
| Executable SHA-256 | `FCBB28AF496EAB726238905FB085F6D325AF4A7BE745A8D89824A68B5E08B59C` |

Build output: `E:\reap-convergence-build\d15\ramf_admission_test.exe`

The MASM diagnostic now preserves Win64 nonvolatile `R12` with an explicit
save/restore and performs real pairwise range classification for all 66 pairs.
This closes the corrected V307 diagnostic/admission checkpoint. It does not
claim V308 payload integrity or native writer/reader persistence; those remain
open.
