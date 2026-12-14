# Genesis RAMF V307 native differential receipt

Source baseline: `bb7d094d82178157795ff3b4681333bcbe9104cc`

The C++ validator remains the checked reference implementation. A native
`ml64.exe` entry point, `Genesis_RamfValidateDirectoryNative`, now exposes the
same contract through the x64 ABI. The differential executable exercises both
entry points on the canonical image and malformed images.

| Check | Result |
| --- | --- |
| MASM assembly | exit `0` |
| C++ compilation | exit `0` |
| Native link | exit `0` |
| C++ canonical admission | PASS |
| MASM canonical admission | PASS |
| C++/MASM overlap agreement | PASS |
| Duplicate and malformed rejection | PASS |
| Runtime exit | `0` |
| Executable size | `111104` bytes |
| Executable SHA-256 | `5EB510A938731A33B31293553441412CDF815E0F4E7EBBF0780D89C41CB7AD40` |

Build output:
`E:\reap-convergence-build\v307-native\ramf_directory_validate_test.exe`

The full project CMake configure was also attempted. It stopped during
generation with missing `CMAKE_ASM_COMPILE_OBJECT`; therefore authoritative
CTest registration is intentionally still open and no CTest PASS is claimed.
