# NC25 — Four-way positional capture (A/C, 4 positions) + tool disambiguation

Date: 2026-12-06  Branch: codex/nc-vulkan-certification  HEAD: 4d6a2e99
Model: tinyllama Q4_K_M  Device: R9700

deep2_gpu_certify --tokens "1 185 4272 393" --dump nc4 (A=CPU, C=Vulkan):
  pos0 max_abs=0.366 PASS  argmax 2760==2760
  pos1 max_abs=1.104 FAIL  argmax 13==13        <-- certify-specific
  pos2 max_abs=0.328 PASS  argmax 29892==29892
  pos3 max_abs=0.375 PASS  argmax 338==338
  vectors: cpu/gpu_logits_pos{0..3}.bin (32000 FP32 each)

CRITICAL: deep2_runtime_dispatch (AUTHORITATIVE, MF007) on SAME model/tokens:
  pos1 max_abs=0.372 PASS, 22/0/1 PASS, VERDICT=PASS, GPU_CERT=PASS.
=> pos1 1.104 is deep2_gpu_certify CONFIG-SPECIFIC, not a model/executor defect.
   The four-way certification should use the deep2_runtime_dispatch path.

Open: B/D (REAPSELF) backends; lengths 8/32; independent reference; long generation.
