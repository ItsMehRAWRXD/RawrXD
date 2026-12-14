# Genesis RAMF v2 ABI receipt

Date: 2026-12-13 (America/New_York)

The canonical native ABI is the existing `genesis_g19.inc`, not the GCM1
conversation companion format. `src/genesis/ramf_v2_abi.hpp` now exposes the
same packed layout to production C++ code without defining a second wire
format.

Verified contract:

- magic `0x464D4152`, version `2`
- six sections, payload offset `0x180`
- 64-byte header
- 48-byte section descriptor
- 32-byte concept record
- 24-byte CSR edge
- 64-byte provenance record with full SHA-256
- 16-byte triple record

Verification:

```text
clang++ -std=c++17 -x c++ -I. -fsyntax-only -
COMPILE_EXIT=0
```

This closes GF001 (authoritative ABI reconciliation). GCM1-to-RAMF mapping,
native MASM serialization/deserialization, production runner integration and
cross-reader interoperability remain open; no compatibility claim is made
until those paths execute against the real format.
