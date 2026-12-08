# R05-06 — Canonical type reconciliation + production GENERAL_CONVERT fixtures

Date: 2026-12-04
HEAD: dc5b68f6e2

## Type reconciliation (BF16 vs MXFP4)
Authoritative vendored enum (3rdparty/ggml/include/ggml.h):
  GGML_TYPE_Q8_0=8, Q2_K=10, Q3_K=11, Q4_K=12, Q5_K=13, Q6_K=14,
  GGML_TYPE_BF16=30, GGML_TYPE_MXFP4=39, GGML_TYPE_COUNT=40.
=> kTypeBF16=30 is CORRECT. The earlier "GPT-OSS MXFP4 = type 30" report was
   mistaken; MXFP4 is 39. No code change required. Planner/registry/loader/writer
   all use these codes consistently.

## Production GENERAL_CONVERT through the ACTUAL writer (R05-06)
tests/reap_writer_general_convert_test.cpp synthesizes minimal F32/F16/BF16 GGUF
inputs (2 FFN_DOWN tensors, 512 elems each), runs the real writeTransformed()
(BALANCED), parses + independently decodes outputs:
  PASS F32 GGUF -> GENERAL_CONVERT   (type changed, transformed>0)
  PASS F16 GGUF -> GENERAL_CONVERT
  PASS BF16 GGUF -> GENERAL_CONVERT
  PASS PRESERVE byte-exact (0 transformed)
  WRITER_GENERAL_CONVERT pass=4 fail=0
This exercises the production writer GENERAL_CONVERT branch (bounded streaming
decodeToF32->encodeFromF32), NOT merely the registry convert().

## Full regression (build-n02, all rebuilt)
  reap_q4k_to_q2k_test          PASS 21/21
  reap_quant_range_test         PASS 9/9
  reap_general_encoder_test     MATRIX 24/24 + edge 4/4
  reap_writer_general_convert_test  PASS 4/4
  CLI dry-run (prior)           no regression

R05-06=PASS
PRODUCTION_GENERAL_CONVERT_DEMONSTRATED=true (F32/F16/BF16 through real writer)
CANONICAL_TYPE_RECONCILIATION=PASS (BF16=30, MXFP4=39)
REGRESSION_SUITE=PASS (all 4 suites)
FIRST_GENERATION_MODEL=PENDING (R06 original F16 source acquisition)