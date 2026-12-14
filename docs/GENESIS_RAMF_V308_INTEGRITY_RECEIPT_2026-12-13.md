# Genesis RAMF V308 integrity receipt

The first V308 integrity checkpoint is integrated into the authoritative MSVC
CMake/CTest path. It uses the dependency-free CRC64/XZ implementation and the
existing repository SHA-256 implementation; no external crypto runtime is
required.

| Check | Result |
| --- | --- |
| Fresh CMake configure | exit `0` |
| Native compilation/link | exit `0` |
| C++ CRC64/XZ `123456789` vector | PASS (`995DC9BBDF1939FA`) |
| Independent MASM CRC64/XZ vector | PASS (`995DC9BBDF1939FA`) |
| SHA-256 `abc` vector | PASS |
| CRC corruption detection | PASS |
| Authoritative CTest | `1/1 PASS` |
| CTest runtime | `0.02 s` |
| Executable size | `29696` bytes |
| Executable SHA-256 | `D5CEA7293E29AE2266528FEE6081E5CE6D488FACDDEB49B5659CCFF106946AEB` |

Build directory:
`E:\reap-convergence-build\v308`

Whole-image, section and referenced-payload checksum binding remain the next
V308 steps. This checkpoint does not claim RAMF serialization or persistence.
