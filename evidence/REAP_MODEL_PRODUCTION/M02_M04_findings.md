# REAP Physical Quantization — M02/M04 Findings (BLOCKED, precisely identified)

Date: 2026-12-04
HEAD: 13b4405a9f

## M02 — Physical quantization compiler: current state

Inspected the REAP production path:
- `src/deep2/ReapWriter.cpp` is **byte-preserving by design** (line 147:
  "production-safe REAP operation is byte-preserving until typed GGUF";
  line 202 requires `sourceTensor->type == outputTensor->type`). It does NOT
  perform physical requantization.
- `rawr-reap wrap` / `selfcontained` = lossless packaging only (no type change).
- `rawr-reap reap` / `auto` = expert reduction (MoE only) + planning; the
  physical type conversion stage is the missing canonical native piece.

Available verified quantization PRIMITIVES (not yet wired into a native REAP
encoder dispatch):
- GGML `from_float` per-type encoders in `3rdparty/ggml/src/ggml-cpu`
  (quantize_row_q8_0/q4_K/q5_K/q6_K/q2_K/q3_K/IQ*/MXFP4, etc.).
- GGML `to_float` decoders for dequantizing source tensors to f32.
- Reference `llama-quantize.exe`
  (F:\rawrxd\wp01_reference\build\bin\Release\llama-quantize.exe).

MISSING (M02 deliverable, NOT implemented this session):
- A native REAP typed-GGUF writer that dequantizes source tensors (to_float),
  selects a per-tensor target type from a mixed-precision plan, re-encodes via
  from_float, and streams a new typed GGUF — reusing the existing primitives.

## M04 — First newly quantized model: BLOCKED (no high-precision source)

Attempted to physically requantize TinyLlama (only available small dense model):
- Source: tinyllama-1.1b-chat-v1.0.Q4_K_M.gguf (Q4_K_M: 135 q4_K + 21 q6_K + 45 f32).
- Reference encoder REFUSES: "requantizing from type q4_K is disabled"
  (hard guard; LLAMA_QUANTIZE_ALLOW_REQUANTIZE env had no effect in this build).
  This confirms the directive warning that requantizing already-compressed
  weights degrades quality and is disabled by default.
- No F16/BF16/F32 high-precision source exists in the current inventory
  (all primary targets are already Q2_K/Q3_K/Q4_K/Q4_0 quantized).
- Failed partial writes (52.9 MB, first tensor only) were removed; source
  models untouched.

BLOCKER: producing a genuine NEW quantized artifact requires either
(a) a high-precision (F16/BF16/F32) source model, or
(b) completing the native REAP physical requantization encoder (M02).

PHYSICAL_QUANTIZATION_EXECUTED=false (blocked: no high-precision source + native encoder not implemented)
TRANSFORMED_TENSORS=0
INDEPENDENT_DECODER_VALIDATION=NOT_RUN

## What IS operational (verified)
- REAPSELF standalone packaging (TinyLlama .reapsc, external_backing_used=false,
  SELF_CONTAINED_EXACT, 0.887% lossless entropy savings).
- A01 request-scoped telemetry (committed a08c572f2a).
- Native GPU summary readback: 20 B/token vs legacy 513024 B/token (25,651x fewer
  logical bytes) — R9700/RX7800XT 8/8 parity, 20/20 fixtures.

## Next required actions (unblock M04)
1. Obtain/produce a high-precision source (download an F16 TinyLlama/Llama-3.2-3B,
   or dequantize an existing model to F16 as an explicit intermediate — NOT a
   requantization of quantized weights for the PRESERVE profile).
2. Implement the native REAP typed-GGUF physical quantization encoder (M02/M03):
   to_float -> mixed-precision plan -> from_float -> stream typed GGUF + REAPSELF.
3. Then produce REAP-PRESERVE / BALANCED / ULTRA candidates from the F16 source.

OFFLINE_QUANTIZATION=NOT_RUN (blocked)
EXPERT_REDUCTION=NOT_APPLICABLE (dense source)
REAPSELF_PACKAGING=PASS (lossless only so far)
PRODUCTION_CERTIFICATION=NOT_RUN