# R05 — General Native Encoder Registry (VERIFIED)

Date: 2026-12-04
HEAD: a25f901913
Lane B (R05). Self-contained; does NOT touch the uncommitted GPU-entropy set.

## Implementation
- src/deep2/ReapGeneralEncoder.hpp — general native quantization encoder registry.
  Reuses vendored GGML primitives: ggml_get_type_traits(type)->to_float (decoder)
  and ->from_float_ref (encoder). BOUNDED f32 working buffer (chunked, `workElems`),
  never materializes a whole model in f32. Checked arithmetic; explicit rejection of
  unsupported conversions and insufficient capacity.
  - decodeToF32(srcType,...) : F32/F16/BF16/Q4_K -> f32 (bounded blocks)
  - encodeFromF32(dstType,...) : f32 -> Q8_0/Q6_K/Q5_K/Q4_K/Q3_K/Q2_K
  - convert(...) : full src->f32(chunk)->dst with error metrics (maxAbs/MAE/RMSE/cosine/nonfinite)
- tests/reap_general_encoder_test.cpp — independent matrix + edge fixtures.
- CMakeLists.txt — reap_general_encoder_test target (links ggml-base), ctest "reap_general_encoder".

## Fixture results (build-n02/reap_general_encoder_test.exe)
  MATRIX pass=24/24   (4 sources x 6 targets)
  PASS zero constant Q4_K->Q2_K
  PASS insufficient capacity rejected
  PASS unsupported target rejected
  GENERAL_ENCODER pass=4 fail=0

## Supported conversion matrix (VERIFIED 24/24)
  Sources: F32, F16, BF16, Q4_K
  Targets: Q8_0, Q6_K, Q5_K, Q4_K, Q3_K, Q2_K
  (Existing native Q4_K->Q2_K encoder preserved; this registry adds the general path.)

R05_ENCODER_MATRIX=VERIFIED (24/24)
R05_FIXTURE=PASS (4/4)
R05_PRODUCTION_BUILD=PENDING (rawr-reap integration into canEncode/ReapDensePlanner = R05-05 follow-up)

## Remaining R05-05 (production integration)
- Extend canEncode()/ReapDensePlanner to recognize the general matrix.
- Wire the registry into the hardened ReapTransformedWriter (preserve transactional
  publication + --authorize-requant consent + metadata handling).
- Rebuild rawr-reap; rerun 34/34 encoder + 26/26 writer + 24/24 general fixtures.
(Deferred to avoid colliding with the uncommitted GPU-entropy files in the shared tree.)