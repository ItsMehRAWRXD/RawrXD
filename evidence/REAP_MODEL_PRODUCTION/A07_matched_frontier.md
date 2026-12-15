# A07 / SPRINT 10 — Matched-size adaptive rate-distortion frontier

All artifacts from the SAME corrected source:
`tinyllama-original-bf16.gguf` SHA-256 `8a539972...a548f5f` (2,201,806,208 bytes).
Optimizer: constructive-greedy (approximate), role-weighted SSE objective,
canonical planLayout physical sizing, canonical writer with typeOverrides.
PREDICTED_ACTUAL_SIZE_PARITY=EXACT for every artifact; source unchanged in all runs.

| Target (bytes) | Actual complete bytes | Headroom | Distortion objective | Distribution |
|----------------|-----------------------|----------|----------------------|--------------|
| 629,253,504 (ULTRA-matched)   | 629,204,352   | 49,152  | 4393.09  | Q4_K=106, Q5_K=38, Q3_K=9, Q6_K=3, COPY_EXACT=45 |
| 750,000,000 (adaptive target) | 749,983,104   | 16,896  | 1472.14  | Q5_K=115, Q6_K=26, Q4_K=15, COPY_EXACT=45 |
| 1,139,205,504 (BALANCED-matched) | 1,139,107,200 | 98,304 | 56.9397 | Q8_0=130, Q6_K=26, COPY_EXACT=45 |

COPY_EXACT=45 = PROTECTED tensors (fixed precision floor). 156 tensors transformed
via GENERAL_CONVERT in every configuration.

## Observations
- Distortion decreases monotonically with physical size (4393 -> 1472 -> 57).
- Intermediate precisions (Q3_K/Q4_K/Q5_K/Q6_K) are selected at tighter budgets;
  Q8_0 dominates at the 1139MB budget. This is the measured rate-distortion frontier.
- These are weight-space numerical distortion proxies, NOT semantic quality.
  Semantic evaluation (Lane C) is required before any quality claim.
- Model binaries are NOT committed (evidence only); artifacts live under
  E:\reap_prod\tinyllama\.