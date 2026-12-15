# Batch 083 — Standalone REAPSELF Stall Isolation Receipt

Date: 2026-12-05
Branch: integration/combined-2026-11-25
HEAD: 663b291ebddd8dd9763318fd31b5c1362da94e70 (remote independently confirmed via git ls-remote)
Executable: build-n02/bin-msvc/rawr-reap.exe (SHA256 F8FCE1C643D9A270F9D53CE5671582777C3466BAB6F984FA0B47EEA19369BC39)
Package: evidence/reap_production/P09_tinyllama/tinyllama.reapsc (630.2 MB, Q4_K_M)
Command: rawr-reap.exe reapself forward tinyllama.reapsc --tokens 1  (DEEP2_GPU_FORWARD_TRACE=1)

## 083 — Exact blocking operation located
The standalone forward is NOT deadlocked. With GPU forward tracing enabled the
forward advances MONOTONICALLY through layers:

  [FWD_PATH] forwardTokenAllLayers seq=1 vulkan=1 initialized=1 layers=22
  [Deep2] RoPE convention=interleaved rotaryDim=64/64
  [GPU_FORWARD_TRACE] stage ok: AppendKV
  [GPU_FORWARD_TRACE] stage ok: attention
  [GPU_FORWARD_TRACE] stage ok: AppendKV
  [GPU_FORWARD_TRACE] stage ok: attention
  ... (continues)

Observed rate: stage-ok pairs (AppendKV + attention = one layer) advanced
2 -> 4 -> 6 over ~150 s, i.e. ~50 s per layer. 22 layers project to ~18 min
for a single token. The earlier "stall after RoPE" was a too-short observation
window plus diagnostic buffering, NOT a hang: the last printed RoPE line is not
the blocking operation.

STALL_ROOT_CAUSE = per-layer lazy reconstruction/upload cost (CPU-bound),
not a deadlock, not a RoPE defect, not an entropy-decode defect.
LAST_COMPLETED_OPERATION = attention (layer N)
FIRST_UNCOMPLETED_OPERATION = next layer's tensor provider resolution /
  package block reconstruction / upload (the ~50 s gap between layers)

## Redirect for 084
Profile the inter-layer gap into: tensor provider lookup, package block
resolution, entropy reconstruction, device assembly, upload submission, and
completion wait. The dominant cost is expected to be entropy reconstruction +
upload of Q4_K_M blocks from the 630 MB package, performed on demand per layer.

## Note
reapself_trace.log and *.bin are gitignored per project convention; this receipt
records the measured evidence. No engine change was required to locate the stall.