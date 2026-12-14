# Genesis RAMF fixed-width negative-test receipt

Baseline: `aab928a752f5f3910a6bc929e192ea08deeb2175`

The native MASM validator and C++ reference oracle were each tested with an
incorrect record width for every fixed-width section:

`1, 3, 4, 6, 7, 8, 9, 10, 11, 12`

All ten incorrect-width mutations were rejected by both implementations.
CSR row pointers (section 2) and lexicon bytes (section 5) remain variable-width
and were not incorrectly constrained.

| Check | Result |
| --- | --- |
| MASM assembly | exit `0` |
| C++ compilation/link | exit `0` |
| Fixed-width negative cases | `10/10` |
| C++/MASM agreement | `20/20` checks |
| Runtime exit | `0` |
| Executable size | `113152` bytes |
| Executable SHA-256 | `5D892BAD3D9336A71EA8904F3AFF044485F4774E73F3F029948DA149F7B3645F` |

Build output:
`E:\reap-convergence-build\width-negative\ramf_width_negative_test.exe`

MASM unwind directives now immediately follow their corresponding register
saves. Payload descriptor geometry remains distinct from referenced variable
payload data; V308 integrity validation is still open.
