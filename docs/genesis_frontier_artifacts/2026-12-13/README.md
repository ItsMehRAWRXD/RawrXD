# Genesis FG006–FG040 candidate bundle

Baseline: `ItsMehRAWRXD/RawrXD`, `codex/reap-convergence`, `5c2017e2f8528dfda46b9a13d230b76dc3b58183`. This is a standalone source candidate, not a remote commit or a 35-milestone certification. The earlier FG005 SHA-256 source is included for dependency completeness; it is not yet Windows-certified. The new production-oriented MASM primitives are image/section/payload checksum binding and bounded typed-graph BFS. The C++ code is an executable reference host, not a replacement for the requested final native engine. See MILESTONES.tsv for the exact scope and open work of all 35 items.

## Wire decisions needing integration review

The RAMF v3 extension uses the published packed 64-byte header, 48-byte descriptors, 12 section IDs, and defined record widths. Whole-file CRC64/XZ treats bytes 36..43 as zero, without copying or mutating the image. Section CRC covers exactly the descriptor's declared bytes. SHA-256 checks canonical 32-byte digest bytes of each referenced payload. This candidate proposes a **packed, descriptor-ordered payload arena starting immediately after the maximum nonempty section end and ending at EOF**, strictly increasing nonzero payload IDs. It deliberately does not silently choose a representation for old variable-width base sections: the reference writer leaves all six base sections empty and refuses nonempty base sections on restore. It cannot migrate a full graph or provenance-bearing RAMF image. The production contract needs to explicitly adopt or revise this arena policy. No format-version change is claimed.

Native integrity is an integrity stage, not a complete admission API: first invoke the existing independent directory validator; then integrity binding; then full semantic cross-reference validation before live state mutation. Callers must provide valid readable spans and disjoint buffers. The reference host uses a stricter ordered-directory check, validates its subset of references and rejects unknown scope, duplicate live questions and invalid generation chains. It does not use the authoritative native directory validator in standalone tests. Checksums are not authentication.

## Local verification

```
python3 local/translate_masm.py
cmake -S . -B build-local -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_ASM_COMPILER=clang
cmake --build build-local
ctest --test-dir build-local --output-on-failure
```

The local translated assembly uses Microsoft x64 ABI calls on Linux. Translation strips MASM-specific unwind directives and rewrites syntax, so it cannot validate ML64 grammar or PE unwind data. `local/CTEST_LOCAL_RECEIPT.txt` is actual local execution output, not a Windows or repo CTest receipt. The graph harness compares 400 random typed-graph instances with a separate C++ BFS; its O(VE) implementation is a bounded correctness baseline, not a throughput claim. Cold writer and reader are separate CTest processes with controlled fixture records, not real production Genesis conversation data.

## Windows candidate build (not executed here)

From VS x64 Native Tools command prompt:

```
cmake -S . -B build-win -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build-win
ctest --test-dir build-win --output-on-failure
```

This standalone CMake project uses a single native static library owning three ML64 objects. It does not edit the upstream CMakeLists.txt or source files. Integrate only after reviewing the canonical arena contract, FG005 certification and object ownership; do not duplicate existing FG005 symbol providers. Reuse the repository's V307 validator and CTest suite. The reference Win32 save path uses CREATE_NEW, FlushFileBuffers and MoveFileExW; Windows crash recovery, directory durability, competing writers and unwind info remain untested. The reference host has a 64 MiB serialized-image ceiling but allocates complete images and in-memory maps; not a large-scale streaming store. Logical tombstones retain historical bytes; physical erasure is not implemented. GCM1 migration is explicitly held: upstream `src/genesis/conversation_memory.hpp` stores original string IDs, project/conversation strings, generation and timestamp metadata; this reference model does not losslessly map all these fields. No automatic style learning, learned semantics, general reasoning or frontier benchmark claim is made.
