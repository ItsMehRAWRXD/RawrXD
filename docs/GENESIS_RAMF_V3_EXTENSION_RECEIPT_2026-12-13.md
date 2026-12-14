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
same field order. Native assembly was initially unavailable on `PATH`; the
toolchain was subsequently recovered through Visual Studio discovery.

The declarations now use `STRUCT 1` to match the packed C++ wire ABI. Header
offset guards cover directory, size, checksum, payload and reserved fields;
the C++ view has corresponding `offsetof` assertions. C++ layout verification
returned exit 0. `ml64.exe`, `link.exe` and `cl.exe` were not found, so no
native assembly result is claimed.

## Native assembler recovery

Visual Studio Build Tools were found through `vswhere`:

```text
C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools
MSVC 14.44.35207
```

After initializing `vcvars64.bat`, the real MASM layout probe assembled
successfully:

```text
ml64.exe /nologo /c /Fo ramf-v3-layout-probe.obj ramf_v3_layout_probe.asm
ML64_EXIT=0
OBJECT_SIZE=456 bytes
```

This closes native declaration assembly/layout acceptance only. It does not
yet certify a RAMF v3 image writer, reader or production runtime.

## Field-offset completion

The MASM declarations now guard representative offsets across every v3 record
type, including directory ranges, scope payload IDs, memory generations,
supersession IDs, association payloads, tombstone generations and payload
digests. The corresponding C++ `offsetof` assertions remain enabled.

```text
CPP_LAYOUT_EXIT=0
ML64_EXIT=0
OBJECT_SIZE=460 bytes
```

This closes V304-R3. Serialization, validation and independent restoration are
still open.

## V305 version dispatch

`src/asm/rgie/ramf_dispatch.asm` now provides the native version-only entry
point. It checks null input, the six-byte minimum, RAMF magic and the version
word before any version-specific structure is read. It routes only v2 and v3;
unsupported versions return an explicit error.

Native acceptance used the recovered MSVC x64 environment:

```text
ML64_EXIT=0
CL/LINK_EXIT=0
RUNTIME_EXIT=0
```

The runtime harness covered valid v2 and v3 images, truncation, bad magic,
null input and an unsupported version. Header, directory and payload
validation remain separate milestones.

## V306 header validation

`ramf_validate.asm` now validates the common 64-byte header before any live
state mutation. It performs version-specific v2/v3 checks for magic, minimum
image size, section geometry, total size and 64-byte payload alignment, with
explicit error results for malformed input.

Native acceptance:

```text
ML64/CL/LINK_EXIT=0
RUNTIME_EXIT=0
```

The harness covered valid v2 and v3 headers, truncation, bad magic,
unsupported version, invalid section count and misaligned v3 payload origin.
Directory overlap and per-section integrity remain open.
