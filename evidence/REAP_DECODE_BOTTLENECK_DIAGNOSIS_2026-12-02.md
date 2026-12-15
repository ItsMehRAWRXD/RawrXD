# REAP Decode Bottleneck Diagnosis (R9700, gemma3-1b-Q2_K)

Date: 2026-12-02
Tools: deep2_bench_tps.exe, deep2_parity_trace.exe
Device: AMD Radeon AI PRO R9700 (ordinal 0)

## Measured (decode 64, runs 3)

Baseline:   PREFILL 5.564  DECODE 3.118  STEADY 3.167 tok/s
Tiled:      PREFILL 5.55-5.86  DECODE 3.20-3.38  STEADY 3.31-3.41 tok/s
Fused env:  PREFILL 5.520  DECODE 2.867  STEADY 2.914 tok/s  (NO improvement)

## Root cause — HOST ORCHESTRATION, not GPU compute

- per_token submits = 104.4, waits = 104.4  (one synchronous submit + fence
  wait PER DISPATCH).
- gpu_time_share = 53-56% of the decode window. The GPU is IDLE ~44-47% of the
  wall time waiting on host submit/queue round-trips.
- 6678 submits for 64 tokens. Each endSubmitWait does vkQueueSubmit +
  vkWaitForFences (30 s timeout) — a full CPU<->GPU round trip per op.
- Device memory stable (652 MB, alloc_failures=0). No leak. Correctness PASS,
  identical tokens across all paths.

## The defect ("fucked up")

`RAWRXD_GPU_FUSED=1` produced IDENTICAL submit counts (6678) to the unfused
path — the fused single-command-buffer batching is NOT taking effect for the
benchmark/decode path. The per-layer fused recording
(forwardGpuContiguousRange -> BeginFusedLayer/EndFusedLayer) is bypassed by the
path the bench/decode exercises, so every op still submits+waits individually.

Additionally, several hot-path dispatches hard-refuse fused mode
(e.g. DispatchGemvQuantFromDevice: `if (fused_) return false;`), so even when
fused recording is active those ops cannot join the batch.

## Precise mechanism (runtime_graph_executor.cpp + vulkan_compute.cpp)

`Executor::ExecuteToken` (line ~4997) ALREADY opens a per-token fused window:
`runtime_fuse_ = !getenv("DEEP2_NO_RUNTIME_FUSE")` (default ON) ->
`QuantDot::BeginFusedLayer()` (line ~5159), guarded by a FuseGuard that calls
`EndFusedLayer()` on exit.

`dispatchOps` (vulkan_compute.cpp:2292) ALREADY honors fused mode:
`cmd = fusedCmd_; own = !fused_; if(own) beginCommand; ... if(!own) return true;`
So RMSNorm / ResidualAdd / SwiGLU / SiLU / ReLU2 / GPTOSS all RECORD into the
fused buffer and do NOT submit. Those are already batched.

The remaining `decode_submits_per_fwd = 106` come from ops that require
SYNCHRONOUS completion and therefore still submit+wait individually:
- `DispatchGemvQuantFromDevice` (vulkan_compute.cpp:~4789):
  `if (fused_) return false;  // synchronous consumer requires an owned submission`
  -> the device-resident GEMV path REFUSES fused mode, so every dot either
  submits on its own or falls to the host/batch path.
- Attention / MLA / SSM / MoE device ops that read back synchronously.
- `UploadBuf` / `DownloadBuf` transfers (per-token logits readback + any
  uncached weight upload).

Root: the Executor's per-op contract assumes each op completes synchronously
(so the host can read its output immediately). That assumption is what forces
106 submit+fence round trips and idles the GPU ~44-47%.

## Fix (throughput lever)

1. Remove the synchronous-completion assumption on the hot path: let GEMV /
   attention / MoE / SSM record into the fused buffer (drop
   `if (fused_) return false`) and defer ALL host readbacks to the single
   EndFusedLayer completion (logits, KV, recurrent state).
2. Keep the single terminal EndFusedLayer submit+fence per token.
3. Fix the intra-batch barrier scope (the documented fused race is ordering).
4. Target: collapse 106 submits/token -> ~1, recovering the ~44% idle GPU time
   (theoretical decode ceiling ~ 3.15 / 0.56 ~= 5.6 tok/s at parity).

Note: `dispatchOps`-based ops are ALREADY fused; the conversion work is
concentrated in the GEMV/attention/transfers that read back synchronously.

## Note

deep2_token_profiler.exe refuses this model ("lacks token_embd.weight /
output.weight"); roofline tool is synthetic-only. The bench + parity tools
provided the attribution above.