# Genesis RAMF v3 extension contract

Date: 2026-12-13 (America/New_York)

RAMF v2 remains sealed and unchanged. This checkpoint defines a separately
versioned RAMF v3 ABI for the conversation fields that v2 cannot represent:
scope ownership, memory records, generations, associations, tombstones and
lossless variable-length payloads.

The contract is declared in `src/genesis/ramf_v3_abi.hpp` and includes packed,
static-size-checked layouts for the header, section descriptors and all six
extension record types. New section identifiers begin at 7, leaving the six
v2 section identifiers untouched.

Verification:

```text
clang++ -std=c++17 -x c++ -I. -fsyntax-only -
COMPILE_EXIT=0
```

This is an ABI-definition checkpoint, not runtime certification. MASM
declarations, native image validation, legacy v2 rejection, GCM1 migration and
independent writer/reader execution remain open.

## Geometry correction

The initial draft's fixed payload offset was corrected before runtime use. With
the default twelve-section directory:

```text
directory_offset = 64
descriptor_size = 48
section_count = 12
payload_alignment = 64
first_payload_offset = align_up(64 + 12*48, 64) = 640
```

Scope payload references are 64-bit payload IDs, matching the other v3
records. Compile-time verification now also asserts the computed offset and
all record sizes.

The matching MASM declaration file is now
`src/asm/rgie/ramf_v3.inc`; it contains native `.ERRNZ` size guards and the
same field order. `ml64.exe` was not available in this environment, so native
assembly and runtime image generation remain unverified.

The declarations now use `STRUCT 1` to match the packed C++ wire ABI. Header
offset guards cover directory, size, checksum, payload and reserved fields;
the C++ view has corresponding `offsetof` assertions. C++ layout verification
returned exit 0. `ml64.exe`, `link.exe` and `cl.exe` were not found, so no
native assembly result is claimed.
