# Code-Level Gap Scan Addendum — 2026-11-28

HEAD: 99b0888f56
Method: ripgrep marker counts over src, include, tools, tests.
Globs excluded evidence/, cert-6711ff6f2f/, .kilo/, ~dev/, build*/.
Marker counts are indicators, not defects. "stub" includes legitimate
asm/instruction stubs and cannot be treated as a defect count.

## A. Marker totals

| Marker | Files |
|---|---|
| TODO | 192 |
| FIXME | 29 |
| HACK | 16 |
| XXX | 25 |
| "not implemented" | 45 |
| "unimplemented" | 26 |
| "stub" | 241 |

## B. Highest-density files (TODO/FIXME/HACK/XXX, todo app excluded)

| File | Count |
|---|---|
| src/asm/quantum_beaconism_backend.asm.backup | 72 |
| src/qtapp/MainWindow.cpp | 53 |
| src/qtapp/MainWindow_v5.cpp | 45 |
| src/subagent_core.cpp | 34 |
| src/ggml-cpu/ops.cpp | 32 |
| src/ggml-opencl/ggml-opencl.cpp | 27 |
| src/ggml-cpu/ggml-cpu.c | 18 |
| src/ggml-cann/ggml-cann.cpp | 17 |
| src/ggml-sycl/ggml-sycl.cpp | 17 |
| src/ggml.c | 15 |
| src/ggml-hexagon/ggml-hexagon.cpp | 11 |
| src/ggml-webgpu/ggml-webgpu.cpp | 10 |
| src/ggml-sycl/mmq.cpp | 10 |
| src/ggml-cuda/ggml-cuda.cu | 10 |

## C. Highest-density "not implemented / unimplemented" files

| File | Count |
|---|---|
| src/ggml-opencl/ggml-opencl.cpp | 10 |
| src/deep2/modelgenie/tests/ModelGenomeCapabilitiesTests.cpp | 10 |
| src/deep2/modelgenie/CapabilityManifest.generated.hpp | 6 |
| src/deep2/QuantParityRegistry.cpp | 6 |
| src/ggml-cuda/fattn-mma-f16.cuh | 6 |
| src/deep2/modelgenie/ModelGenomeReader.cpp | 6 |
| src/ggml-vulkan/ggml-vulkan.cpp | 5 |
| src/deep2/QuantParityRegistry.h | 4 |
| src/ggml-metal/ggml-metal-device.cpp | 3 |
| src/ggml.c | 3 |

## D. Interpretation

1. The 45 "not implemented" files are concentrated in optional ggml backends
   (OpenCL, CANN, SYCL, Metal, CUDA, Hexagon, WebGPU) and in ModelGenome /
   QuantParityRegistry. These are breadth gaps, not necessarily product-path
   blockers; the shipping path is CLI + Win32IDE + Deep2 Vulkan/CPU.
2. src/subagent_core.cpp (34 markers) and src/qtapp/MainWindow*.cpp (53 + 45)
   are the largest non-vendored TODO clusters on or near the product path.
3. The 241 "stub" files are dominated by legitimate asm stubs and must not be
   reported as 241 defects.
4. No marker scan can substitute for the failing test and runtime receipts;
   GAP-001 and GAP-002 remain the authoritative P0 evidence.

## E. New register entries

| ID | Sev | Gap | Evidence |
|---|---|---|---|
| GAP-024 | P3 | 192 files carry TODO/FIXME/HACK/XXX with no triage or ownership | this scan |
| GAP-025 | P3 | Optional ggml backends incomplete (OpenCL/CANN/SYCL/Metal/CUDA/Hexagon/WebGPU) | 45 not-implemented files |
| GAP-026 | P3 | ModelGenome / QuantParityRegistry unimplemented paths | 10 + 6 + 6 markers |

## F. Milestone impact

- M-G05 native quant coverage: QuantParityRegistry gaps are relevant.
- M-G06 cross-arch parity: optional backend gaps are relevant.
- M-D11 sovereign M5 grouped math canary: no marker evidence either way;
  status remains untracked.
- No gate status changes from this scan. CERTIFIED=0 RELEASE=HELD.