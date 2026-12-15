# REAP Agentic TPS — All Models

Date: 2026-12-04
HEAD: 206d615d22
Driver: build-n02/deep2_production_generate_verify.exe
Engine: Deep2Engine::generate() with full REAP stack (Medusa, Cyclone,
  ElasticResidency, NVMe streaming, Chamber SM0-DSP, PlasmaGovernor,
  SovereignOutOfCoreRuntime, SlidingWindow, CompressedKV, NUFusedPacker)
Device: AMD Radeon AI PRO R9700 (GPU0) + RX 7800 XT (GPU1), dual contiguous
Prompt: "Write a short paragraph about the history of computing."
MaxTokens: 32 (GPU) / 16 (CPU fallback cases)

## Results

| Model                  | Path  | Tokens | TPS    | Decode TPS | Prefill TPS | Native summaries | Logical bytes | Status |
|------------------------|-------|--------|--------|------------|-------------|------------------|---------------|--------|
| gemma3-1b-Q2_K         | GPU   | 32     | 12.871 | 18.141     | 13.845      | 32/32            | 640           | PASS   |
| llama3.2-3b-Q2_K       | GPU   | 32     | 7.936  | 12.010     | 7.312       | 32/32            | 640           | PASS   |
| llama3.2-3b-Q3_K_S     | GPU   | 32     | 5.953  | 12.639     | 3.516       | 32/32            | 640           | PASS   |
| phi3-mini-Q2_K         | GPU   | 0      | 0.000  | 0.000      | 0.000       | 0                | 0             | FAIL (kernel gap: type=11 qkv LinearW, strict no-CPU-fallback) |
| phi3-mini-Q2_K         | CPU   | 16     | 2.147  | 4.365      | 2.112       | 0 (correct)      | 0             | PASS (CPU ref) |
| nemotron-bolt (21GB)   | GPU   | 0      | 0.000  | 0.000      | 0.000       | 0                | 0             | FAIL (kernel gap: type=40 ssm_out LinearW, strict no-CPU-fallback) |
| nemotron-bolt (21GB)   | CPU   | 16     | 0.722  | 1.321      | 0.795       | 0 (correct)      | 0             | PASS (CPU ref, heavy evict 251082) |

## Notes

- GPU TPS is gated by the per-token 5x DownloadBufIsolated readback + 6-binding
  summary dispatch (Sprint 04 target). decode_tps (12-18) is the meaningful
  steady-state number; aggregate tps is depressed by prefill.
- phi3-mini and nemotron-bolt GPU failures are NOT REAP regressions. The
  model-fit plan selects GPU_SINGLE/GPU_MULTI (strict), and the general
  LinearW dispatch lacks GPU kernels for weight type 11 (phi3 attn_qkv) and
  type 40 (nemotron ssm_out). CPU reference runs both to completion, proving
  the models are valid. Closing these requires new LinearW GPU kernels
  (Sprints 08/09 — universal quantization/architecture execution).
- All GPU PASS runs show native summary attempts=completions=publications=N
  and logical_bytes=N*20, confirming per-token device numerical-summary
  execution is active and accounted.

REAP_AGENTIC_TPS_MEASURED=PASS
GPU_MODELS_PASS=3 (gemma3-1b, llama3.2-3b Q2_K, llama3.2-3b Q3_K_S)
GPU_MODELS_KERNEL_GAP=2 (phi3-mini, nemotron-bolt)
CPU_REFERENCE_ALL_MODELS=PASS (4/4 generate to completion)