# G-STREAM Universal Tiled GEMV — Runtime Parity Evidence

Date: 2026-12-02
Revision: integration/combined-2026-11-25 @ 0a32eff099 (+ uncommitted evidence)
Executable: build-n02/bin/deep2_parity_trace.exe (MSVC Release)
Device: AMD Radeon AI PRO R9700 (ordinal 0, vendor 0x1002), Vulkan
Model: gemma3-1b-Q2_K.gguf (Q2_K / GGML type 10 tensors)
Authoritative shader: src/deep2/shaders/gemv_q4k.spv (34552 bytes, regenerated
from deep2_qgemv.comp by the CMake rule; identical size to deep2_qgemv.spv)

## Command

Tiled (opt-in):
  RAWRXD_GPU_STREAM_TILE=1 deep2_parity_trace.exe --model gemma3-1b-Q2_K.gguf --gpu --generate 4

Baseline (no tiling):
  deep2_parity_trace.exe --model gemma3-1b-Q2_K.gguf --gpu --generate 4

## Result — identical for both runs

pos=0 token=1   argmax=9572   max_logit=34.785122
pos=1 token=185 argmax=182501 max_logit=40.158516
GENSTREAM: 182501 40.158516 13498 36.725197 108896 30.600670 501 33.602585
gpu_calls=915 cpu_calls=0 fallback=<none>

## Conclusion

The universal tiled streaming path (bounded rolling-window reconstruction +
dispatch, device-derived output alignment, completion-driven per-tile lease and
descriptor reclamation) executes end-to-end on real hardware with ZERO host
fallback and produces logits/tokens IDENTICAL to the non-tiled baseline.

This establishes runtime numerical parity for the tiled path on Q2_K (type 10)
and Q3_K (type 11). Q4_K (type 12) and the remaining formats are covered by the
same code path but were not separately exercised in this run.

## Second format — Q3_K (type 11), llama3.2-3b-Q3_K_S.gguf

Tiled and baseline both:
pos=0 token=1   argmax=14924  max_logit=6.772943
pos=1 token=185 argmax=128009 max_logit=10.606743
GENSTREAM: 128009 10.606743 128006 14.514355 128006 22.519011
gpu_calls=788 cpu_calls=0 fallback=<none>

Identical tiled vs. baseline. Runtime parity now proven for Q2_K and Q3_K.

## TPS benchmark (deep2_bench_tps, gemma3-1b-Q2_K, R9700, decode 64, runs 3)

Baseline (no tiling):
  PREFILL_TPS=5.564  DECODE_TPS=3.118  STEADY_DECODE_TPS=3.167  E2E_TPS=0.097
  gpu_calls=11998 cpu_calls=0 fallback=<none>  VERDICT PASS

Tiled (RAWRXD_GPU_STREAM_TILE=1):
  RUN1 PREFILL=2.225 DECODE=3.200 STEADY=3.413
  RUN2 PREFILL=5.553 DECODE=3.379 STEADY=3.391
  RUN3 PREFILL=5.857 DECODE=3.304 STEADY=3.314
  gpu_calls=11998 cpu_calls=0 fallback=<none>  VERDICT PASS  (GENSTREAM identical)

Observation: tiled path is modestly faster (~+5-8% steady decode) with IDENTICAL
tokens. Dominant bottleneck is HOST ORCHESTRATION, not GPU compute:
gpu_time_share ~56% of the window; ~104 submits/token (6678 submits / 64 tokens).
Reducing per-token submit/queue overhead (NCRO) is the primary throughput lever.