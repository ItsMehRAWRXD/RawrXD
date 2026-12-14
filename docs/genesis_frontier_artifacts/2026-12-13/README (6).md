# Genesis — convergence candidate (FG041–FG180 + native multimodal)

This is a partial convergence delivery, NOT a completed general-purpose intelligence. It combines five existing standalone source packages into one CMake project with one native static library and one reference static library. Duplicate math and media files were byte-identical and are owned once. Six test executables link against these common libraries. The earlier FG001–FG040 native persistence and graph archive was not present in the working directory; it is not included or silently reimplemented. No upstream source changes or GitHub publication were made.

## Actual local results

- Release: 26/26 CTest groups passed; ASan/UBSan reference-host Debug: 26/26 passed.
- Native archive: 36 unique Genesis exports, six assembly objects, no undefined external symbols reported by nm.
- New `Genesis_ComposeRgb`: 1,000 randomized byte-exact comparisons against independent C++ computation.
- Factorized visual model: 9/9 leave-one-color/shape-motion-pair-out image experiments and 9/9 four-frame video experiments, byte exact and corresponding label recovery. Empty learner abstains. Factors are learned from the eight remaining combinations in each fold. No full withheld RGB example is stored. The factorized baseline stores foreground colors and binary masks, not a neural semantic representation; it assumes uniform background, one foreground color and explicitly supplied labels. It is not robust to arbitrary imagery, new factor values, natural-language descriptions or unseen motions. The original dense neural model still fails its separate held-out composition measurement; its existing CTest group passes because it reports that measurement without requiring it to improve. Do not interpret 26/26 as a generalization gate.
- Cross-domain executable checks checked math, approved arithmetic, adaptive token snapshot restore, visual learning, native raster processing and RGB clip round-trip. The first run failed because the new test supplied grayscale frames to the RGB clip codec. Corrected the test to honor the existing RGB contract; both first and final receipts included. The test is a common-library integration smoke test, not one autonomous intelligence loop.

## Reproduction

Linux x64: `cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_ASM_COMPILER=clang`, `cmake --build build`, `ctest --test-dir build -V --output-on-failure`.

The included translated Intel-syntax assembly uses Microsoft x64 ABI; Windows ML64 syntax, unwind records, PE linking and RawrXD repository integration have NOT been executed. For Windows use VS x64 Native Tools command prompt and `cmake -S . -B build-win -G Ninja -DCMAKE_BUILD_TYPE=Release`, `cmake --build build-win`, `ctest --test-dir build-win -V --output-on-failure`. Sanitizers instrument the C++ host, not assembly. GPU shader files are inherited unexecuted candidates, not a GPU dispatch implementation.

## Native factor composition ABI

`Genesis_ComposeRgb(mask, rgb, n, fg, bg)` accepts caller-validated disjoint spans: n mask bytes, 3*n RGB output bytes. Mask zero selects background, nonzero selects foreground. Colors packed 0x00BBGGRR. The kernel has no external function calls, allocation or mutable global state. The learning/recognition algorithm is a reusable C++ reference in include/genesis_factor.hpp, not a native model. The six assembly modules are not a zero-CRT executable. The C++ test/reference hosts require the standard library.

## Required production closure (existing roadmap; no new FG IDs)

1. Recover exact canonical roadmap titles and prior FG001–FG040 sources; verify FG005, canonical RAMF integrity, native graph and conversation memory.
2. Reconcile existing upstream symbol ownership and one context ABI. Port reference algorithms to native MASM; implement allocation, verified persistence, and CLI lifecycle without third-party runtime dependencies.
3. Replace disconnected domain fixtures with shared learned semantic representations and a native recurrent language encoder/decoder, spatial encoder/decoder and temporal latent dynamics.
4. Train on genuine authorized text, source, images and video, with disjoint evaluation and unseen concepts, paraphrases, compositions, reasoning tasks, real source and multimodal samples. No pretrained transformer required, but general intelligence is not guaranteed by architecture alone.
5. Execute ML64 and authoritative repository tests; physical GPU parity and memory/residency evidence; independent cold restart with learned parameters; measured generalization and resource budgets. Require actual independent evidence before any release decision.

PROMOTE=0; RELEASE=HELD. Neither AGI nor general-purpose intelligence is claimed. The package does not certify the 180 roadmap IDs.
