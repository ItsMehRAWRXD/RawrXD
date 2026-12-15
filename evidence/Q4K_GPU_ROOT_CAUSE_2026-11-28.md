# Q4_K GPU data-path root cause candidate — 2026-11-28

Finding:
- CPU authority `src/deep2/QuantKernelRegistry.cpp:488-540` implements
  **Q4_K x Q8_K** (ggml mul_mat): activation quantized to Q8_K, integer dot.
- GPU shader `src/backend/gemv_q4k.comp` implements **FP32 dequantize + FP32 dot**
  (no Q8_K activation quantization, no integer accumulation).
- These are different arithmetic paths, which explains finite-but-wrong GPU logits
  and the serial-vs-batched divergence when the GPU path is active.

Evidence:
- CPU-only parity PASS (RAWR_REAP_CPU_ONLY=1, 96.46 s).
- GPU default FAIL (maxAbs ~0.495).
- Shader lines 1-62: dequant to float, sum float.
- CPU reference lines 533-540: production GEMV must follow Q4_K x Q8_K.

Next:
- Implement Q8_K activation quantization + integer dot in gemv_q4k.comp (or a new
  gemv_q4k_q8k.comp), regenerate SPIR-V, re-run #74.
- Do not loosen tolerance or disable the test.

Status: GPU_Q4K_PARITY=OPEN, root cause localized to arithmetic-path mismatch.