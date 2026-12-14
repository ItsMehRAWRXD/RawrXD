# Genesis RAMF V307 native differential receipt

Source baseline: `bb7d094d82178157795ff3b4681333bcbe9104cc`

The C++ validator remains the checked reference implementation. A native
`ml64.exe` implementation, `Genesis_RamfValidateDirectoryNative`, now performs
its own v3 header, directory, geometry, extent, alignment and 66-pair overlap
checks through the x64 ABI. The differential executable exercises both entry
points on the canonical image and malformed images.

| Check | Result |
| --- | --- |
| MASM assembly | exit `0` |
| C++ compilation | exit `0` |
| Native link | exit `0` |
| C++ canonical admission | PASS |
| MASM canonical admission | PASS |
| C++/MASM canonical agreement | PASS |
| C++/MASM overlap agreement | PASS |
| C++/MASM duplicate rejection | PASS |
| C++/MASM alignment rejection | PASS |
| C++/MASM header rejection | PASS |
| Runtime exit | `0` |
| Executable size | `111104` bytes |
| Executable SHA-256 | `2074DE6B767D6F0002DFC4ABEA08707ABCE54F7E364C227E79DC81372C412A52` |

Build output:
`E:\reap-convergence-build\v307-native2\ramf_directory_validate_test.exe`

The full project CMake configure was also attempted. It stopped during
generation with missing `CMAKE_ASM_COMPILE_OBJECT`; therefore authoritative
CTest registration is intentionally still open and no CTest PASS is claimed.
