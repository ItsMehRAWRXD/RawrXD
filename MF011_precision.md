# MF011 — pos1 is inherent GPU-vs-CPU GEMV precision, not a kernel bug

Date: 2026-12-06  Branch: codex/nc-vulkan-certification

Experiment: extended OpLinear GPU routing from kind==8 (Q5_K) to include kind==0
(Q4_K) via GenericVulkan::MatVec. Result: pos1 BIT-IDENTICAL (max_abs=1.104,
cos=0.9965125) — no change. Reverted.

Conclusion:
- GPU attention reduction is opt-in (DEEP2_RUNTIME_GPU_ATTN off) => certify uses
  CPU attention + GPU Q/K/V projections.
- Both GPU GEMV kernels (legacy QuantDot and GenericVulkan) agree with each other
  but differ from the CPU DequantPrefix+matmul reference by ~0.3-1.1 per element.
- pos0: softmax over 1 element => output==V => only V GEMV error (0.366) => PASS.
- pos1: softmax over 2 elements => Q/K score precision surfaces => 1.104 => FAIL.
- argmax agrees (13), all finite, cos 0.9965 => NOT a functional defect.

So MF011's pos1 FAIL is an inherent GPU-vs-CPU GEMV precision gap amplified by the
2-element decode softmax, not a fixable kernel-choice bug. The 3 failing regression
checks are precision-threshold failures at decode, not functional errors.

Options (no tolerance inflation):
1. Make the GPU Q/K/V GEMV bit-match the CPU reference (deep kernel work; production
   Deep2Engine already achieves bit-exact decode via a different path).
2. Route the score path through the bit-exact production Deep2Engine GEMV.
3. Accept GPU-vs-CPU precision with a documented, justified decode tolerance
   (requires explicit authorization; not done here).
