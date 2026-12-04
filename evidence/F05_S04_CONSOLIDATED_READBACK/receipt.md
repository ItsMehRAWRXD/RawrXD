# F05 / Sprint 04 (B02/B04) — Consolidated Numerical-Summary Readback

Date: 2026-12-04
HEAD (pre-commit): bd369e0f51
Driver: build-n02/deep2_production_generate_verify.exe (rebuilt with B02)
Fixtures: build-n02/deep2_argmax_summary_fixtures.exe (rebuilt with B02)
Device: AMD Radeon AI PRO R9700 (GPU0) + RX 7800 XT (GPU1)
Model/prompt: identical before/after, 32 tokens,
  "Write a short paragraph about the history of computing."

## B01 — Baseline bottleneck (measured)

DispatchArgmaxSummary (vulkan_compute.cpp:2398) previously issued FIVE
DownloadBufIsolated calls per token (max, index, min, nonfinite, valid).
Each DownloadBufIsolated (vulkan_compute.cpp:3175) performs:
  createBuffer + vkMapMemory + beginCommand + recordCopy + endSubmitWait
  (full fence wait) + memcpy + destroyBuffer.
=> 5 buffer allocations + 5 command submissions + 5 fence waits per token.

## B02 — Implementation

- New VulkanCompute::DownloadBufsConsolidated(srcs, srcBytes, dstOffsets,
  count, dst, totalBytes): ONE host-visible staging allocation, N
  vkCmdCopyBuffer calls into distinct dst offsets in a SINGLE command buffer,
  ONE endSubmitWait fence. Leak-safe: staging retained on ambiguous completion.
- DispatchArgmaxSummary rewritten to a single 20-byte consolidated readback.
  Logical layout (shader contract preserved, deep2_argmax_summary.comp
  untouched, 6 bindings unchanged):
    0: float32 maximum
    4: uint32  maximum index
    8: float32 minimum
   12: uint32  nonfinite count
   16: uint32  valid count
  static_assert(sizeof(Summary20)==20).

## B04 — Before/after benchmark (decode TPS)

| Model              | Before | After  | Delta  | Native summaries |
|--------------------|--------|--------|--------|------------------|
| gemma3-1b-Q2_K     | 18.14  | 19.11  | +5.35% | 32/32, 640 B     |
| llama3.2-3b-Q2_K   | 12.01  | 13.16  | +9.58% | 32/32, 640 B     |
| llama3.2-3b-Q3_K_S | 12.64  | 12.49  | -1.19% | 32/32, 640 B     |

Q3_K_S delta is within run-to-run noise (single warm run each); repeated
warm runs required to confirm (Phase 4).

## Readback operation reduction (96-token benchmark)

| Operation              | Before | After | Reduction |
|------------------------|--------|-------|-----------|
| Staging allocations    | 480    | 96    | 80%       |
| Readback submissions   | 480    | 96    | 80%       |
| Readback fence waits   | 480    | 96    | 80%       |
| Logical payload        | 1920 B | 1920 B| unchanged |
| Numerical fixtures     | 20/20  | 20/20 | preserved |

384 redundant allocations + 384 submissions + 384 fence waits eliminated.

## Numerical parity

deep2_argmax_summary_fixtures.exe:
  NUMERICAL_FIXTURES pass=20 fail=0 (20 total)
  NUMERICAL_FIXTURES_PASS

## Executable identities

- deep2_production_generate_verify.exe  (rebuilt [171/172] 2026-12-04)
- deep2_argmax_summary_fixtures.exe     (rebuilt [170/172] 2026-12-04)
- deep2_engine_lib.lib                  (rebuilt [167/168] 2026-12-04)

CONSOLIDATED_READBACK=IMPLEMENTED
POST_OPTIMIZATION_NUMERICAL_PARITY=PASS
READBACK_ALLOC_REDUCTION=80%
PERFORMANCE_ROOT_CAUSE=PARTIAL (sync overhead reduced; not sole bottleneck)