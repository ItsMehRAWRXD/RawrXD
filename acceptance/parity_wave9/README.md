# Wave 9 — native component integration boundary
Date: 2027-01-02. Release held; all gate judgments remain OPEN.

The repository now has a caller-owned, versioned C interface in
`src/asm/genesis/v3/gv3_native_bundle.h` and its implementation
`gv3_native_bundle.c`. It calls the actual existing lexical selector,
lexical context admission/page helpers, typed IR synthesizer, and native
natural-language Python synthesizer. The selector type declarations have
been extracted without changing their layout or selector behavior.
The root Genesis static-library list includes the new compilation unit.
An executable needs to reference the adapter to pull it from that archive.

## Where to integrate
The separate Windows Digest runtime has its own dictionary, discourse state,
RAMF journal and executable. Its actual `gd_*.c` sources were not present
in this repository checkout. Do not replace that engine with the hosted
driver. Compile the adapter with `gv3_aixd_ir.c`, `gv3_lang_synth.c` and
`gv3_py_synth.c` and existing headers/native runtime support; the Digest
owner must map appropriate learned single-word senses and cues into the
published GlSense/GlSyn types (48 senses and 128 aliases per selector
invocation, eight cues per sense). It must retain its general dictionary
and chatterbox instead of pretending this bounded selector implements
all 813 senses or general dialogue. Store and recover state in the real
existing RAMF journal, using the validated restore API, and propagate
capacity or invalid-input failures. The adapter's token count uses the
existing ASCII lexical format, not model BPE or a neural context window.

The adapter itself uses no host I/O or allocation and the hosted O2 object
had only the two expected unresolved synthesis references. A Windows
MSVC/MASM link, import audit, and actual Digest integration are still open.
The test driver is a hosted C executable with standard I/O, not zero-CRT
Genesis.exe.

## Independently run
From the repository root, with Python 3 and a GCC-compatible hosted C compiler:

    python tests/genesis_native_bundle_stress.py --receipt bundle.normal.json
    python tests/genesis_native_bundle_stress.py --ubsan --receipt bundle.ubsan.json
    python tests/genesis_same_component_artifact.py --receipt regression.normal.json
    python tests/genesis_same_component_artifact.py --ubsan --receipt regression.ubsan.json

Both bundle modes ran 100,123 uninterrupted fixture turns, checked every
answer and state counter against an independently constructed oracle, checked
500,352 lexical tokens, rejected invalid/budget inputs without state loss,
compared an exact page boundary, and independently executed two synthesized
Python functions on 400 inputs. A new process was provided a caller-owned
checkpoint and checked restoration. These tests do not write RAMF files or
verify the user's in-flight partial-page stress. The four prior component
oracle suites also passed in each of the normal and UBSan configurations.
Full dialogue scoring, general synthesis, true restart persistence, and the
integrated Windows build are not certified by these receipts.
