# NC22 — Position-1 Numerical Discrepancy Analysis

Date: 2026-12-06  Branch: codex/nc-vulkan-certification
Exe: build-nc/bin/deep2_gpu_certify.exe  Model: tinyllama Q4_K_M  Device: R9700

Captured vectors (gpu_certify_dump): cpu/gpu_logits_pos{0,1}.bin (32000 FP32 each).

Error characterization (CPU A vs Vulkan C):
  pos0: maxAbs=0.3656 @idx136  rmse=0.06512  count(|err|>0.5)=0     -> diffuse small error, PASS
  pos1: maxAbs=1.1044 @idx11059 rmse=0.22312 count(|err|>0.5)=884   -> broad systematic error, FAIL
  pos1 worst element: cpu=-3.3546 gpu=-2.2502 (GPU less negative by 1.10)

Interpretation:
Position 1 is the first decode step (state-dependent: KV append + attention over pos0/pos1).
The error is BROAD (884/32000 = 2.8% of vocab with |err|>0.5), not a single-logit artifact,
so it is a systematic decode-path numerical divergence (KV-cache/attention/normalization),
NOT a single kernel glitch. Argmax still agrees (13==13) because the top logit is robust.

Next (step 04-09): capture per-layer residuals at pos1 (RAWRXD_SNAPSHOT_LAYERS) to find the
first divergent layer, then intra-layer op boundaries (RMSNorm, QKV, RoPE, KV append,
attention, O-proj, residual, FFN), then identical-operand replay of the first divergent op.
Do not modify passing kernels until the first divergent op is isolated.
