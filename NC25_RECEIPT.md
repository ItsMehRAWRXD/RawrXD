# NC25/NC30 — Positional Logit Capture (partial: A vs C)

Date: 2026-12-06
Branch: codex/nc-vulkan-certification  HEAD: 8848ac95
Exe: build-nc/bin/deep2_gpu_certify.exe  Model: tinyllama-1.1b-chat-v1.0.Q4_K_M.gguf
Device: AMD Radeon AI PRO R9700 (Vulkan, healthy, no device loss)

Captured positional vocab vectors (32000 FP32 = 128000 B each):
  cpu_logits_pos0.bin  (backend A, resident GGUF CPU)
  gpu_logits_pos0.bin  (backend C, resident GGUF Vulkan)
  cpu_logits_pos1.bin  (backend A)
  gpu_logits_pos1.bin  (backend C)

Per-position parity (from full_model_receipt.json):
  pos0: finite=32000 gpu_argmax=2760 cpu_argmax=2760 cos=0.9996452 max_abs=0.3656 PASS
  pos1: finite=32000 gpu_argmax=13   cpu_argmax=13   cos=0.9965125 max_abs=1.104  FAIL
  gpu_calls=310 cpu_calls=0 fallback=<none>
  elapsed_ms=7290
  status=EXECUTION_PASS_WITH_INTERNAL_DIAGNOSTIC
  certification_status=BLOCKED_NO_INDEPENDENT_REFERENCE

Open: pos1 max_abs=1.104 decode discrepancy; backends B/D (REAPSELF) not captured;
independent reference not supplied; sequences 2/4/8/32 not captured.
