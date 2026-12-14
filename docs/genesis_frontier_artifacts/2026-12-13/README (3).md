# Genesis FG111–FG145 — Batch 5 of 6

Standalone candidate for the previously established Batch 5 topic range: GPU acceleration, multimodal perception and initial image synthesis. Exact canonical milestone titles were not recovered; MILESTONES.tsv is an explicitly provisional mapping of the 35 existing IDs, not a change to the authoritative roadmap. No prior gate is promoted. No remote repository was modified.

## Source and architecture

- `native/genesis_fg_media.asm`: five real leaf x64 MASM procedures using Microsoft ABI; no external calls, CRT calls, imported weights, transformers or global mutable state. Scalar CPU kernels, not SIMD performance claims.
- `src/genesis_fg5.cpp`: C++20 reference host for strict P6 image and PCM16 WAV ingestion, resize, edges, visual descriptors, L1 matching, bounded labeled exemplar learning, audio features and class-mean visual synthesis. Standard library is a host dependency; full native port is open.
- `gpu/`: three GLSL Vulkan compute shader candidates for grayscale conversion, blend and PCM energy contributions. No shader compiler, Vulkan SDK headers or exposed GPU device were found locally. No SPIR-V, GPU dispatch, actual GPU timing or CPU/GPU parity is claimed.
- `tests/test.cpp`: four CTest groups; real execution using translated assembly with Microsoft x64 ABI on Linux.

## ABI and resource contracts

All native calls require caller-validated readable/writable spans and counts. RgbGray expects packed RGB triples and disjoint output; Sad8 accumulates unsigned byte absolute differences, count <= UINT64_MAX/255. PcmEnergy requires signed PCM16 and count <= 2^32; returns an exact 64-bit sum of squares. Blend8 takes a fifth stack argument 0..256; invalid weights return 0 without writing, successful calls return 1. Output may exactly alias either blend input, not partially overlap. Hist8 increments 256 caller-owned uint64 bins; caller must ensure existing bins plus count cannot overflow, and bins must not overlap input. Empty input performs no accesses. No native routine allocates. The reference host limits images to 1,048,576 pixels, audio to 1,048,576 samples and learner to 64 labeled 16x16 exemplars. Reference P6 accepts only `P6\nW H\n255\n` followed by the exact raster, no comments or alternate whitespace. WAV accepts canonical 44-byte header mono PCM16 layout only. No semantic interpretation of audio or general image recognition is claimed.

The learner uses nearest exemplar L1 distance over 4x4 RGB samples, rejects ties across different labels and abstains beyond a caller threshold. Synthesis averages pixels of same-label learned 16x16 images. It is not a diffusion system, general prompt-based image generator or model equivalent. The held-out fixture contains only four solid-color examples; no generalization claim beyond this fixture. No checkpoint format introduced; RAMF integration is open.

## Local reproduction (executed)

```sh
python3 local/translate_masm.py
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_ASM_COMPILER=clang
cmake --build build
ctest --test-dir build -V --output-on-failure
```

The translator strips MASM syntax directives and emits Intel-syntax assembly; local execution does not certify ML64 or Windows PE linking. ASan/UBSan covers compiled reference-host code, not instrumentation of the assembly itself. Receipts under `local/` are actual build and test outputs.

## Windows candidate (not executed)

From VS x64 Native Tools prompt:

```powershell
cmake -S . -B build-win -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build-win
ctest --test-dir build-win -V --output-on-failure
```

To compile the GPU shader candidates with a locally available glslangValidator, add `-DFG5_COMPILE_SHADERS=ON` during configure. This only compiles; it does not dispatch. See `gpu/INTEGRATION.md` for required parity and ownership contract. Reconcile exported symbol providers and canonical Genesis ABI before integrating with RawrXD. Do not introduce a second independent production engine. Formal certification and publication remain held.
