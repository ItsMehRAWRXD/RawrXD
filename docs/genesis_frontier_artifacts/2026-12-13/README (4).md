# Genesis FG146–FG180 — Batch 6 of 6

Standalone final-range candidate, not a final production certification. Exact original FG146–FG180 names are unavailable here; the mapping preserves the numbers and previously established scope but is provisional. No remote changes. Batch 5 media source is carried unchanged for reuse of the RGB luminance and blend primitives. Do not duplicate ownership of these symbols in RawrXD.

## Implemented
Five new Microsoft x64 ABI leaf routines: reversible frame XOR, sum of squared differences, per-channel accumulation, rounded mean, and thresholded channel-change count. All use caller-owned buffers, no imports or mutable globals. Buffer sizes are validated by the reference host; native routines expect readable/writable spans, exact aliasing only where documented, and bounded arithmetic. XOR is not compression. Mean requires valid sums <= 255*count. No Windows unwind/ML64 validation has been performed. Reference host uses C++20 standard library, no neural model dependencies.

The clip learner stores up to 64 labeled exemplars, up to 16 labels, 32 frames per clip, 1024x1024 per frame, and at most 16 MiB of stored pixel payload in aggregate. That is not a peak working-set bound. It computes a learned class-average aligned clip, ranks by squared pixel error, rejects ties and excessive error, and resamples by phase interpolation. It does not learn general motion dynamics, generate arbitrary prompts, or support audio/video synchronization. The Y4M exporter produces uncompressed monochrome video using the inherited native luminance kernel. No external codec is used by the candidate; FFmpeg is an independent local verification tool only.

GFV1: 4-byte magic, little-endian u32 width/height/fps/frame count, first RGB raster then XOR of each raster with its predecessor, trailing little-endian CRC64/XZ over all preceding bytes. GFL1: 4-byte magic, u32 observation count, each observation u32 label length + printable ASCII label + u32 clip byte length + GFV1 clip, trailing CRC64/XZ. Checkpoint restores validate into a temporary store before swapping. No claim of authentication or secure deletion; old checkpoint copies may retain forgotten labels. These are proposed standalone formats, not RAMF revisions. Harness file output is not an atomic durable writer. Use authoritative native CRC/SHA and persistence ownership before integration.

## Local reproduction (executed)
```
python3 local/translate_masm.py
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_ASM_COMPILER=clang
cmake --build build
ctest --test-dir build -V --output-on-failure
python3 tools/audit.py
```
The translator runs equivalent Intel syntax on Linux x86-64 with Microsoft calling conventions. It does not certify ML64 parsing or PE/COFF ABI integration. See local receipts for the 7 Release and 7 ASan/UBSan tests; sanitizers instrument the C++ host, not handwritten assembly. Native randomized trials use independent scalar reference calculations. The four held-out motion cases are controlled fixtures, not real-corpus generalization. Independent FFmpeg decoded 5 frames at 24 fps, exactly matching all 80 expected grayscale bytes. `evidence/learned.y4m` and `evidence/cold.gfl` are outputs of the tests, not fabricated evidence.

## Windows reproduction (not executed)
From VS x64 Native Tools command prompt:
```
cmake -S . -B build-win -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build-win
ctest --test-dir build-win -V --output-on-failure
```
Then reconcile original titles; link into the canonical Genesis engine without duplicate symbols; port reference routines to MASM; adopt canonical RAMF schema; validate full authoritative CTest and both physical GPUs; run independent real-corpus evaluation and genuine end-to-end execution. Fast-forward only after acceptance. No promotion or release authorization. The SHA-256 inventory is a local integrity baseline, not signed proof of source authenticity or execution. `audit.py` checks exact bytes against the manifest and always holds production release even when valid.
