# Genesis RAMF CMake/CTest integration receipt

The generic ASM configuration blocker was isolated to `3rdparty/ggml`, whose
Windows MSVC project declaration requested generic `ASM`. On MSVC it now uses
`C CXX`; non-MSVC platforms retain the original `C CXX ASM` declaration.

The RAMF admission target uses an explicit `ml64.exe` custom command so Ninja
does not misname the MASM object during linking.

| Gate | Result |
| --- | --- |
| Fresh CMake configure | exit `0` |
| MASM assembly | exit `0` |
| Native C++ compilation | exit `0` |
| Native link | exit `0` |
| Authoritative CTest | `1/1 PASS` |
| CTest runtime | `0.02 s` |
| Executable size | `18432` bytes |
| Executable SHA-256 | `C247885EC7FF3BDAD479AFC33CA6584E820AA112425778529CA64224E419602C` |

Build directory:
`E:\reap-convergence-build\cmake-fg003-final`

Target: `genesis_ramf_directory_admission`
