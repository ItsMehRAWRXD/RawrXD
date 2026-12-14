# Genesis RAMF section geometry receipt

Baseline: `7f62c0322f135bef9743624a7409c6791bc38c2d`

The C++ reference validator and independent MASM validator now enforce the
fixed-width section contracts already present in `ramf_v2_abi.hpp` and
`ramf_v3_abi.hpp`:

| Section | Width |
| --- | ---: |
| Concepts | 32 |
| CSR edges | 24 |
| Provenance | 64 |
| Triples | 16 |
| Scope | 48 |
| Memory | 64 |
| Generation | 48 |
| Association | 48 |
| Tombstone | 48 |
| Payload descriptors | 56 |

CSR row pointers and lexicon storage remain variable-width contracts and are
not assigned speculative fixed widths.

The fixture now uses ABI-conformant strides and the matrix covers:

- canonical non-overlapping admission;
- declared image-size mismatch;
- overlap rejection;
- valid empty sections;
- duplicate identifiers;
- alignment rejection; and
- nonzero upper bits in the 32-bit section-count field.

| Check | Result |
| --- | --- |
| MASM assembly | exit `0` |
| C++ compilation and link | exit `0` |
| C++/MASM differential matrix | PASS |
| Runtime exit | `0` |
| Executable size | `114176` bytes |
| Executable SHA-256 | `5A9BB5947AAF704B9BA24570E173679D63C149FA9FE6A7460698E23BF273BEB7` |

Build output:
`E:\reap-convergence-build\widths4\ramf_directory_validate_test.exe`

Authoritative CMake/CTest integration and V308 payload integrity remain open.
