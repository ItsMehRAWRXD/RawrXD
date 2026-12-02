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
path the bench exercises, so every op still submits+waits individually.

Additionally, several hot-path dispatches hard-refuse fused mode
(e.g. DispatchGemvQuantFromDevice: `if (fused_) return false;`), so even when
fused recording is active those ops cannot join the batch.

## Fix (throughput lever)

1. Route the production decode path through the fused single-command-buffer
   recording (one submit + one fence per token instead of ~104).
2. Remove the `if (fused_) return false;` guards on hot-path dispatches so
   every op records into the shared command buffer.
3. Keep the per-dispatch barriers (already present) for intra-batch ordering;
   the current fused race is a barrier-scope bug, not a fundamental limit.
4. Target: collapse 104 submits/token -> ~1, recovering the ~44% idle GPU time
   (theoretical decode ceiling ~ 3.15 / 0.56 ~= 5.6 tok/s at parity).

## Note

deep2_token_profiler.exe refuses this model ("lacks token_embd.weight /
output.weight"); roofline tool is synthetic-only. The bench + parity tools
provided the attribution above.