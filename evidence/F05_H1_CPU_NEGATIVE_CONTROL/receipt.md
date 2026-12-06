# F05-H1 / C01 — CPU Negative-Control Verification

Date: 2026-12-04
HEAD: 8b8c2443be (working tree adds H01 driver fix)
Model: llama3.2-3b-Q2_K.gguf
Prompt: "The capital of France is"
MaxTokens: 8
Driver: build-n02/deep2_production_generate_verify.exe (rebuilt with H01 fix)

## Root cause (H01)

The CPU reference driver called engine.enableVulkan(false) AFTER
engine.initialize(config). initialize() -> loadModel() already opened Vulkan
 and dispatched native MoE summaries, polluting the process-global summary
counters with GPU-attempt evidence. A genuine CPU-only run must show 0 native
summary dispatches.

## Fix

Set RAWR_REAP_CPU_ONLY=1 BEFORE engine.initialize() for the cpu mode. This is
the engine's authoritative pre-init CPU path (checked in enhancement startup
before model admission, Deep2Engine.cpp:15742-15746). enableVulkan(false) is
retained after init as belt-and-suspenders.

## Evidence — CPU negative control (fresh process)

  [Deep2Engine] RAWR_REAP_CPU_ONLY=1: CPU reference mode active
  [Deep2Engine] STACK vk=0 mars=0 elastic=1 ... devices=0
  PROD_GENERATE model=llama3.2-3b-Q2_K.gguf prompt_tokens=5 generated=8 stop=COMPLETED greedy=1
  TOKENS: 12366 11 902 374 1101 279 6864 315
  SUMMARY_COUNTERS attempts=0 completions=0 rejections=0 publications=0 logical_bytes=0
  PROD_GENERATE_PASS

CPU_GENERATED_TOKENS=8
CPU_NATIVE_SUMMARY_ATTEMPTS=0
CPU_NATIVE_SUMMARY_COMPLETIONS=0
CPU_NATIVE_PUBLICATIONS=0
CPU_SUMMARY_LOGICAL_BYTES=0
CPU_NEGATIVE_CONTROL=PASS

## Evidence — GPU R9700 native (same model, same prompt)

  MODEL_FIT_GPU_SELECTED stable_id=1002:7551:00000000000167BC (R9700)
  PROD_GENERATE model=llama3.2-3b-Q2_K.gguf prompt_tokens=5 generated=8 stop=COMPLETED greedy=1
  TOKENS: 12366 11 902 374 1101 279 6864 315
  SUMMARY_COUNTERS attempts=8 completions=8 rejections=0 publications=8 logical_bytes=160
  PROD_GENERATE_PASS

## Parity conclusion

CPU and GPU produce the identical 8-token sequence on the same model:
  12366 11 902 374 1101 279 6864 315
CPU shows 0 native summary dispatches; GPU shows 8/8 with 160 logical bytes.
CPU_REFERENCE_SEQUENCE_PARITY=PASS (8/8, counters clean)
R9700_NATIVE_PARITY=PASS (8/8, counters 8/8/8/160)

## Evidence — GPU RX 7800 XT native (same model, same prompt)

  DEEP2_PLAN_SLOT_1_NAME=AMD Radeon RX 7800 XT
  MODEL_FIT_GPU_SELECTED stable_id=1002:747E:00000000000194B9 (RX 7800 XT)
  PROD_GENERATE model=llama3.2-3b-Q2_K.gguf prompt_tokens=5 generated=8 stop=COMPLETED greedy=1
  TOKENS: 12366 11 902 374 1101 279 6864 315
  SUMMARY_COUNTERS attempts=8 completions=8 rejections=0 publications=8 logical_bytes=160
  PROD_GENERATE_PASS

RX7800XT_NATIVE_PARITY=PASS (8/8, counters 8/8/8/160)

NOTE: the 143356 7103 2125 ... sequence referenced in the task brief belongs to
a different (earlier) model and is not the baseline for llama3.2-3b-Q2_K.gguf.