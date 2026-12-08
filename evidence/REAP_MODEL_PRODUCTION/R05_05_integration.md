# R05-05 — General Encoder Production Integration (A/B/C/D)

Date: 2026-12-04
HEAD: 642d97ff6f

## R05-05A — canEncode (ReapDensePlanner.hpp)
- Added kTypeBF16=30.
- canEncode() now accepts the general matrix via isGeneralSrc()/isGeneralDst()
  (F32/F16/BF16/Q4_K -> Q8_0/Q6_K/Q5_K/Q4_K/Q3_K/Q2_K), mirroring
  ReapGeneralEncoder.hpp (kept in lockstep; 24/24 fixture-verified).
- Added ConvClass classifyConv(): COPY_EXACT / FIRST_GENERATION / LOSSY_REQUANT /
  PRECISION_EXPANSION / UNSUPPORTED.
- selectTargetType() extended: Q4_K->Q2_K specialized path preserved; F32/F16/BF16
  first-generation selection by role sensitivity (BALANCED Q5_K/Q4_K, ULTRA Q3_K/Q4_K/Q5_K,
  MINIMUM Q2_K for non-protected). Fail-closed (unsupported -> keep source).

## R05-05B — Transformed writer (ReapTransformedWriter.hpp)
- Pass 1 op classification adds GENERAL_CONVERT (isGeneralSrc && isGeneralDst).
- Pass 2 GENERAL_CONVERT branch: bounded streaming (work chunk 4096 elems, block-aligned),
  decodeToF32 -> encodeFromF32 per chunk, writes packed output, verifies byte count.
  Never materializes the whole tensor in f32; no full-model mmap.
- Preserves specialized Q4_K_TO_Q2_K, COPY_EXACT, transactional temp+publish,
  alias/overwrite protection, --authorize-requant consent, U02 metadata (file_type=1024 mixed).
- Fixed else-if chain (Q4_K_TO_Q2_K made conditional).

## R05-05C/D — Planner + CLI
- Planner uses the verified registry (above). CLI `rawr-reap quantize` unchanged syntax;
  dry-run reports lossy_requantization/mixed_precision/output_file_type + byte counts.

## R05-05 Regression (build-n02, all rebuilt)
- reap_q4k_to_q2k_test   PASS 21/21
- reap_quant_range_test  PASS 9/9
- reap_general_encoder_test MATRIX 24/24 + edge 4/4
- CLI dry-run TinyLlama BALANCED: transformed=56 copied=145 out=517,399,936 (no regression)

R05_PRODUCTION_INTEGRATION=IMPLEMENTED (A/B/C/D)
PRODUCTION_BUILD=PASS
REGRESSION_RESULTS=PASS (encoder + writer + general matrix + CLI dry-run)
PRODUCTION_CONVERSION_MATRIX=24/24 (fixture) + general path wired into writer
FIRST_GENERATION_ARTIFACTS=PENDING (needs F16/BF16 source, R06)