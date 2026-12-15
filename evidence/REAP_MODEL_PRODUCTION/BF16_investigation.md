# BF16 correctness investigation — state + leads (batch 001-005)

Date: 2026-12-04
HEAD: 4e85092f9f

## Reproduced reference anomaly
- BF16 original greedy ("--temperature 0 --top-k 1"): " zastgeb passingdziałeesbahuwe kwiet" (gibberish).
- adaptive 1139MB greedy: " a city that is a world-ren" (coherent).
- Same prompt "The capital of France is", same tokenizer, deterministic greedy.
- => BF16 reference path produces incoherent output; 1139MB (Q8_0-heavy) coherent.

## Execution-path split (source)
- BF16 (and MXFP4) weights: Deep2Engine_GpuForward.cpp:1174 -> GenericVulkan::MatVec
  (host download input -> ggml-backend workspace weight*activation -> upload output).
- Q8_0/Q6_K/Q5_K/Q4_K/Q3_K/Q2_K: gpuPackedType -> gpu->DispatchGemvQuant (Deep2 kernels).
- The 1139MB artifact is Q8_0=130 + Q6_K=26 + COPY_EXACT(BF16)=45. Its BF16 tensors are
  small (norms, attn_q/k, lm_head) and work via MatVec. Pure-BF16 additionally routes the
  LARGE FFN/projection matrices through MatVec.
- LEAD: MatVec is correct for small BF16 tensors but the LARGE BF16 FFN/projection
  matrices (or their workspace caching/stride) are the prime suspect. Not yet confirmed.

## GenericVulkan::MatVec review (generic_vulkan_matmul.cpp:160)
- Validates type in {IQ2_S,MXFP4,BF16,F32}; row_bytes=ggml_row_size(type,cols);
  required=row_bytes*rows; requires weight_bytes>=required; cols%blck==0.
- Workspace cached by key device:type:rows:cols; re-sets weight only if
  resident_source!=weights or resident_bytes!=required.
- POTENTIAL STALE-WEIGHT HAZARD: if a reused packedBytes pointer has identical
  rows/cols/type and the pointer is unchanged but CONTENT differs, the cached weight
  is NOT re-uploaded -> stale weights. Needs verification (does the forward reuse a
  single packedBytes buffer across BF16 tensors of identical shape?).
- DISPROVEN: Deep2Engine_GpuForward.cpp:1157-1158 `packedBytes = stageLogical(wt, staged)`
  where `staged` is a FRESH std::vector<uint8_t> per call -> the pointer differs each
  call -> MatVec `resident_source != weights` triggers a re-upload. No stale-weight hazard.
- No obvious row/col swap in MatVec itself.
- REMAINING LEAD: the MatVec ggml-backend workspace graph for LARGE BF16 matrices
  (FFN/projection) or a numerical/stride issue there. Requires layer-level activation
  comparison (CPU f32 reference vs Vulkan) to locate the first divergence.

## Required next diagnostics (not yet executed)
1. Layer-0 first-divergence: dump BF16 embedding + per-layer activations (CPU reference
   vs Vulkan) for identical token ids; locate first divergent tensor.
2. Verify packedBytes pointer stability/content for same-shape BF16 tensors (stale-weight test).
3. Compare BF16 MatVec output vs a CPU f32 GEMV for one large FFN tensor (numerical parity).
4. Only after root-cause: implement correction in the canonical runtime; do NOT modify the
   original model or add compensating transforms.

## Not PASS
- BF16_REFERENCE, BF16_FIRST_DIVERGENCE, BF16_RUNTIME_CORRECTION, BF16_CPU_VULKAN_PARITY: pending.
- FULL_LOGIT_CAPTURE / NLL / perplexity / KL / cosine: not implemented (receipt lacks logits).
- PACKAGE_DIRECT_FIRST_TOKEN / MIXED_CODEC_GPU_READBACK: pending (package device hang).

## BREAKTHROUGH (batch 008-015): BF16 CONVERSION CLEARED
- bf16_oracle_fixture.cpp: EXHAUSTIVE over all 65536 BF16 patterns, independent
  bit-shift oracle vs ggml type-traits to_float -> ALL bit-exact (incl. signed zero,
  subnormals, nonfinite). Known-value tests PASS. Independent CPU FP32 GEMV reference
  (double accum) PASS for 4x4, 3x5, 5x3, 2048x2048, 5632x2048, 2048x5632, repeated.
- RESULT: BF16_ORACLE_PASS 14/14.
- => BF16->FP32 CONVERSION is NOT the defect. The gibberish originates DOWNSTREAM in
  the Vulkan MatVec graph execution (ggml-backend workspace graph/stride/tensor-layout)
  or a later layer-0 op, NOT conversion. Next: capture MatVec output for one large
  BF16 FFN tensor and compare vs the independent CPU GEMV reference (needs GPU run).

## MATVEC CLEARED (batch 023-027): 154/154 PARITY
- Ran `RAWRXD_FWD_DUMP=1 rawr-reap runtime <bf16> --prompt "The capital of France is"
  --max-tokens 1` -> 154 fwd_dump_*.bin captures (attn_q/k/v/o, ffn_gate/up/down per layer).
- bf16_diff_compare.cpp: for each dump, recompute GEMV from ORIGINAL BF16 GGUF weights
  via independent bit-shift oracle + double accumulation, diff vs production output.
- RESULT: compared=154 divergent=0 -> BF16_DIFF_PARITY_PASS. maxAbs/RMSE/cosine within
  tolerance for ALL tensors incl. large FFN matrices.
- => GenericVulkan::MatVec is NUMERICALLY CORRECT (not the defect). The gibberish is
  downstream of the GEMV: candidates are embedding lookup, RMSNorm (before first MatVec),
  RoPE, attention softmax, residual, or LM-head logit->token sampling.
- NOTE: MatVec correctness is necessary but not sufficient; a wrong INPUT from a prior op
  would still yield a "correct" MatVec output. Next: dump embedding + RMSNorm + RoPE +
  attention + final logits to locate the first divergent op.