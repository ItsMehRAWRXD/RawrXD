# A07 — First actual adaptive model production

Driver: `evidence/REAP_MODEL_PRODUCTION/r08_produce.cpp` (SPRINT 03..07 + A07).
Pipeline: bounded candidate measurement (ReapGeneralEncoder, verified metrics) ->
per-tensor Pareto frontier -> role-weighted SSE objective -> constrained greedy
optimizer using canonical `planLayout` -> canonical `ReapTransformedWriter` with
validated per-tensor `typeOverrides` -> transactional publication.

## Source
- Path: `E:\reap_prod\sources\tinyllama-original\tinyllama-original-bf16.gguf`
- SHA-256: `8a539972739e8d6927c2b0a31de99434fe8c34f00d8af377ab2e8abc9a548f5f`
- Bytes: 2,201,806,208

## Candidate registry (SPRINT 03/04)
- BF16 tensors: 201
- Candidates measured: 1407 (201 x 7: Q8_0,Q6_K,Q5_K,Q4_K,Q3_K,Q2_K,COPY_EXACT)
- Eligible: 1137 (45 PROTECTED tensors restricted to COPY_EXACT)
- Dominated removed: 0 (each precision trades bytes vs error; none dominates)
- Frontier retained: 1137
- Intermediate precisions Q4_K/Q5_K/Q6_K ARE measured and selected (addresses
  preliminary-plan concern that only extremes were used).

## Distortion objective (SPRINT 05)
- Objective = sum_i roleWeight(role_i) * SSE_i, roleWeight LOW=1/MODERATE=2/HIGH=4.
- SSE_i = rmse_i^2 * nElems_i (full element count; rmse from bounded sample).
- Static role sensitivity kept separate from measured numerical error.

## Optimizer (SPRINT 06/07)
- Type: CONSTRUCTIVE_GREEDY (approximate; not proven globally optimal).
- Start: minimum-size eligible candidate per tensor.
- Upgrade: best SSE-reduction per additional physical byte that keeps
  planLayout total <= target; deterministic order.
- Minimum feasible bytes (all Q2_K): 362,816,896.

## Result (A07)
- Predicted complete bytes: 749,983,104
- Actual complete bytes:   749,983,104  (PREDICTED_ACTUAL_SIZE_PARITY=EXACT)
- Budget (750,000,000):    BUDGET_OK=YES (headroom 16,896 bytes)
- Payload bytes: 748,273,664; padding 0
- Precision distribution: Q5_K=115, Q4_K=15, Q6_K=26, COPY_EXACT=45
- Transformed tensors: 156; copied (protected): 45
- Output SHA-256: `8eb4d423cb32037c768da5718db4defcb8926c479dcc022fd2c9a4db7a98af52`
- Reload structural validation: OK (201 descriptors)
- Source unchanged: YES

## Notes / not yet measured
- Peak working memory and wall durations not instrumented in this run.
- Independent decoded numerical distortion of the OUTPUT (vs predicted) and
  semantic quality require the Lane C harness; weight-space RMSE is not semantic
  retention.
- Model binary is NOT committed (evidence only).