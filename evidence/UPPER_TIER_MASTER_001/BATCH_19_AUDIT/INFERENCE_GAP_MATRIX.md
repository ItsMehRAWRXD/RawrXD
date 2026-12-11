# INFERENCE_GAP_MATRIX — Upper-Tier Batch 19

**Audit:** `UPPER_TIER_MASTER_001_BATCH_19_AUDIT`  
**Scope:** `F:\rawrxd` (read-only Deep2 sources/evidence)  
**Date:** 2026-11-11  

```
CERTIFIED=0
PROMOTE=0
UPPER_TIER=0
TIP_CLIMB=HOLD
STUB_ACCEPTANCE=FORBIDDEN
SOURCE_WIRED != RUNTIME_REACHED != CERTIFIED
NOT_RUN != PASS
IN_PROGRESS != PASS
FAIL != PASS
BATCH_19_MILESTONE=NOT_ACCEPTED
WIN32IDE_EDITED=0
BATCH17_BUILD_TOUCHED=0
SEALED_RECEIPTS_REWRITTEN=0
```

## Framing

| Field | Value |
| --- | --- |
| Focus | Deep2 attention / token / single / multi / numerical |
| Authority batch | `DEEP2_NATIVE_CORRECTNESS_BATCH_001` (N01–N05) |
| Historical preserve | `AGGREGATE_DECODE_DEEP2_RUNTIME_001` (cite only; not rewritten) |
| Prior Ollama E2E | `AGGREGATE_DECODE_E2E_001` (separate path) |
| P13 | RECovERED — Deep2 correctness+performance (N01–N05 all PASS, CERTIFIED=0 held) |
| P14 | RECOVERED — STRATA readiness audit (12-gate matrix: 5 PASS / 4 PARTIAL / 2 FAIL-BLOCKED) |

Tracker estimates **unchanged** this audit: engineering 82 / release 58 / AI-IDE 69 / traditional 63. Milestone completion estimate 84 cited only; not raised.

## N01–N05 / P13–P14 matrix

| ID | Name | Source wired | Runtime reached | Runtime pass | Disposition |
| --- | --- | --- | --- | --- | --- |
| N01 | Clean tip rebuild (single+multi) | Yes | Yes | Receipt PASS cited; CERTIFIED=0 | SOURCE_WIRED; RUNTIME_REACHED; not certified |
| N02 | Numerical (attn/NaN + token/logit) | Yes | Yes | Receipt PASS cited; oracle≠promote | SOURCE_WIRED; RUNTIME_REACHED; CERTIFIED=0 |
| N03 | Session isolation | Yes | Yes | Receipt PASS cited; SESSION_ISOLATION_PASS=1 | SOURCE_WIRED; RUNTIME_REACHED; CERTIFIED=0 |
| N04 | Concurrency architecture | Yes | Yes | Receipt PASS cited; mutex-serialized; 4-stream overlap | SOURCE_WIRED; RUNTIME_REACHED; CERTIFIED=0 |
| N05 | E2E stress acceptance | Yes | Yes | Receipt PASS cited; 1/2/4/8 sessions; all exits zero | SOURCE_WIRED; RUNTIME_REACHED; CERTIFIED=0 |
| P13 | Deep2 correctness+performance | N01–N05 ladder | Yes | All N01–N05 PASS; CERTIFIED=0 on receipts | N01–N05 PASS; certification held (CERTIFIED=0) |
| P14 | STRATA readiness | Outside N0x | STRATA 12-gate: 5 PASS / 4 PARTIAL / 2 FAIL-BLOCKED | Not all gates pass | Remains OPEN |

## Aggregate decode (historical cite)

- `AGGREGATE_DECODE_DEEP2_RUNTIME_001`: `deep2_runtime_reached=1`, HTTP fallback 0, stub tokens 0; single TPS ≈0.28; multi TPS ≈0.19; **CERTIFIED=0**.
- Multi is mutex-serialized (`decode_mu_` in `AggregateDecodeDeep2Backend.cpp`); `CONCURRENT=1` ≠ true parallel.
- `MILESTONE_ACK`: do not relabel as full certification; next_batch N01–N05; NOT_VERIFIED includes session isolation, thread-safe shared engine, sustained throughput.

## N01 (cite sealed receipt)

Sealed `N01_CLEAN_TIP_REBUILD/RECEIPT.json` status=PASS, CERTIFIED=0, PROMOTE=0: tip lib rebuild + aggregate single/multi smokes BACKEND=DEEP2, GENERATED_TOKENS 8/12, TPS 0.280010 / 0.179261. Preserves historical AGGREGATE_DECODE baseline without overwrite. `win32ide_untouched=1`.

## N02 (cite sealed receipt)

Sealed `N02_NUMERICAL_CORRECTNESS/RECEIPT.json` status=PASS, CERTIFIED=0: ATTN_FINITE_VALID=1 / ATTN_NAN_REJECTED=1; geometry headDim=64 qHeads=32 kvHeads=4; PREFILL_PARITY_MAX_REL=0; TOKEN_ID_MATCH=1. Explicitly not an external oracle promotion. Tip lib advanced vs N01 sealed hash — N01 smokes remain sealed to N01 HASHES.

## N03 (session isolation — receipt sealed)

Sealed `N03_SESSION_ISOLATION/RECEIPT.json` status=PASS, CERTIFIED=0, PROMOTE=0: two Deep2Engine instances keep independent KV. `KV_PTR_A` and `KV_PTR_B` DISTINCT=1. `SEQ_OUTPUTS_OK=1`. `SEQ_TOKENS_A=[18160,25206,7324,19271,1117,22940]`, `SEQ_TOKENS_B=[22847,13287,22847,10884,4254,8846]`. `CANCEL_ISOLATED=1`. `SESSION_ISOLATION_PASS=1`. Build exit 0. Architecture note: decode mutex serializes GPU for safety (mutex-serialized ≠ true parallel). `win32ide_untouched=1`.

**Verdict:** RUNTIME_REACHED with PASS. Do not invent CERTIFIED=1 — receipt carries CERTIFIED=0.

## N04 / N05 (receipts sealed)

- N04: Sealed `N04_CONCURRENCY_ARCHITECTURE/RECEIPT.json` status=PASS, CERTIFIED=0, PROMOTE=0: product shared engine `AggregateDecodeDeep2Backend` with mutex-serialized decode on single Deep2Engine. `MUTEX_REMOVED=0`, `SHARED_ENGINE_MT_SAFE=0`, `TRUE_PARALLEL_GPU_AGGREGATE=0`. 4-stream overlap exercised: STREAMS=4, GENERATED_TOKENS=16, AGGREGATE_DECODE_TPS_MULTI=0.1599, FAIRNESS_RATIO=0.921433, ALL_SESSIONS_WORKED=1. Does not claim true parallel GPU aggregate or continuous batching.
- N05: Sealed `N05_E2E_STRESS/RECEIPT.json` status=PASS, CERTIFIED=0, PROMOTE=0: E2E stress with 1/2/4/8 sessions. S1: 1 session, 4 tokens, exit 0. S2: 2 sessions, 8 tokens, exit 0, FAIRNESS_RATIO=0.958291. S4: 4 sessions, 16 tokens, exit 0, FAIRNESS_RATIO=0.943618. S8: 8 sessions, 32 tokens, exit 0, FAIRNESS_RATIO=0.921519. All exits zero, errors=0. Product path = single Deep2Engine + decode mutex.

## P13 / P14 mapping

## P13 / P14 mapping

- **P13** owns Batch 19 Deep2 correctness+performance. All N01–N05 receipts PASS with CERTIFIED=0. N01/N02 receipt PASSes are candidate evidence; N03/N04/N05 receipts PASS confirm session isolation, concurrency architecture, and E2E stress on the product path. All receipts carry CERTIFIED=0 — certification is held, not denied. P13 remains OPEN pending certification disposition (not pending test execution).
- **P14** STRATA readiness is adjacent dual-engine/IDE readiness; Deep2 N0x does not close it. STRATA 12-gate matrix (S01–S12): S01/S02/S04/S06/S10 PASS · S03/S05/S09/S11 PARTIAL · S08 FAIL (improvement not achieved) · S07 BLOCKED (architecture) · S12 FAIL (150 TPS floor not met, 35–130× gap). STRATA pilot laws elsewhere remain `STRATA_GPU_PASS != IDE_E2E_PASS`. P14 remains OPEN.

## Controlling blockers

1. **P13_CERTIFICATION_HELD** — all N01–N05 receipts PASS but CERTIFIED=0 on every receipt. Certification disposition is held, not denied; tests are not the blocker.
2. **P14_STRATA_GATES_INCOMPLETE** — STRATA 12-gate matrix: 5 PASS / 4 PARTIAL / 1 FAIL (S08 hotness) / 1 BLOCKED (S07 speculation speedup) / 1 FAIL (S12 150 TPS floor). P14 remains OPEN.
3. Batch17 G1 native IDE rebuild noted as out-of-scope (not fought); this audit path is headless Deep2.

## Rollup

- Receipt PASS cited: N01, N02, N03, N04, N05 (all CERTIFIED=0).
- Runtime reached: N01, N02, N03, N04, N05, historical AGGREGATE_DECODE.
- Runtime pass this audit: 5 (N01–N05 all PASS with receipts).
- Batch 19 milestone: **NOT_ACCEPTED** (CERTIFIED=0 on all receipts; certification disposition held).
- Next executable gate: P13 certification disposition review (all N01–N05 tests PASS; CERTIFIED=0 held on receipts) and P14 STRATA 12-gate completion (S03/S05/S09/S11 PARTIAL, S07 BLOCKED, S08 FAIL, S12 FAIL). Keep `CERTIFIED=0` `PROMOTE=0`.

Authority JSON: `INFERENCE_GAP_MATRIX.json`.
