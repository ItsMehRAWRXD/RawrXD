# Deep2 Executor — Validation Matrix & Implementation Status

Date: 2026-12-02
Revision: integration/combined-2026-11-25 @ a1437d2e43
Device: AMD Radeon AI PRO R9700 (ordinal 0)
Model: gemma3-1b-Q2_K.gguf
Tool: deep2_bench_tps.exe --gpu --device 0

## Item 14 — validation matrix (current binary)

decode=8:   DECODE_TPS=2.317 STEADY=3.499 decode_submits_per_fwd=106 VERDICT PASS
decode=32:  DECODE_TPS=3.146 STEADY=3.485 decode_submits_per_fwd=106 VERDICT PASS
decode=128: DECODE_TPS=3.383 STEADY=3.486 decode_submits_per_fwd=106 VERDICT PASS

All PASS. 106 submits/token persists (item 2 is fused-path-only; the bench
uses the Executor path, which still needs items 1,3-8).

## 14-item status

1  Unify command-buffer recording across all Vulkan ops — PARTIAL (dispatchOps
   already fuses; Executor op handlers still per-op submit).
2  Convert non-dot ops to honor fused context — DONE for device GEMV
   (DispatchGemvQuantFromDevice); attention/MoE/SSM/transfers pending.
3  Correct compute/transfer/visibility/lifetime barriers — PENDING (Executor).
4  Eliminate intermediate host activation readbacks — PENDING (Executor ops are
   host-vector based).
5  Consume ArenaNormed device-side — PENDING.
6  Device-resident router logits/top-k/expert dispatch/weighted FFN — PENDING.
7  GPU-side indirect expert selection — PENDING.
8  Device-resident FFN through residual — PENDING.
9  Reuse descriptors/staging/command buffers/pipelines — PARTIAL.
10 Preserve CPU/parity modes without silent fallback — OK (default unfused).
11 .reapsc ingestion into deep2_bench_tps — PENDING.
12 Validate GGUF + standalone REAPSELF — GGUF done; standalone PENDING.
13 Measure submits/gpu/sync/descriptors/transfers/TPS — DONE (this file).
14 Build/execute/validate/commit/push — matrix PASS; 512-token PENDING.

## Remaining core work (single-pass, runtime-validated)

Convert Executor::ExecuteToken op handlers (OpRmsNorm/OpAttention/OpMoEExecute/
transfers) to record into the fused command buffer and defer host readback to
EndFusedLayer; make MoE routing/device-resident (items 4-8); add .reapsc
ingestion (11); run 512-token + standalone (12,14). Target 106->1 submits/token.