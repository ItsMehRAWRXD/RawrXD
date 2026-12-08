# MF011 — Numerical Defect Isolated to runtime_graph_executor Path

Date: 2026-12-06  Branch: codex/nc-vulkan-certification

Evidence:
  deep2_multitoken_decode_parity (Deep2Engine production path, CPU vs GPU, 8 steps):
    S03_DECODE_LOGIT_PARITY maxAbs=0.0 maxRel=0.0 nonFinite=0 steps=8
    S03_TOKEN_MATCHES=8/8  failures=0
    S03_SUMMARY prefill_parity=PASS decode_parity=PASS decode_logit_parity=PASS
  => Deep2Engine GPU decode is BIT-EXACT vs CPU.

  deep2_gpu_certify (runtime_graph_executor path):
    pos0 maxAbs=0.3656 PASS ; pos1 maxAbs=1.104 FAIL (rmse 0.223, 884 broad errors)

Conclusion:
The large pos1 logit divergence reported by MF011 is NOT in the production
Deep2Engine decode (which is bit-exact). It is isolated to the
runtime_graph_executor-based certify/dispatch path. The correction belongs in
src/deep2/runtime_graph_executor.cpp (and possibly generic_vulkan_matmul.cpp),
which are the files already modified but uncommitted. The production runtime
(rawr-reap / Deep2Engine) must remain untouched/passing.

Next: diff runtime_graph_executor's decode path against Deep2Engine's
forwardGpuContiguousRange (bit-exact) to find the divergent op (KV indexing,
RoPE, attention, or GEMV variant), correct it, and re-run deep2_gpu_certify to
confirm pos1 PASS while multitoken_decode_parity stays bit-exact.
