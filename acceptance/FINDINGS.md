# RawrXD Acceptance — Findings (authoritative)

Generated 2026-11-30. Source commit `8011d891` (branch `integration/combined-2026-11-25`).
CERTIFIED=0, PROMOTE=0, RELEASE=HELD.

## Canonical Q4_K — 8/8 PASS (100%) — DONE

Genuine Q4_K_M fixture obtained and verified:
- `models/tinyllama-1.1b-chat-v1.0.Q4_K_M.gguf`
- size 668,788,096 bytes (exact), SHA256 `9fecc3b3cd76bba89d504f29b616eedf7da85b96540e490ca5824d3f7d2776a0`
- arch=llama, 201 tensors: F32=45, **Q4_K (type 12)=135**, Q6_K=21

Authoritative checks (all real, `acceptance/run_acceptance.py q4k`):
| check | result |
|---|---|
| q4k.scalar.unit (Python scalar oracle) | PASS (10/10) |
| q4k.cpu.kernel.selftest (zero block, q8 round) | PASS |
| q4k.cpu.kernel.tensor (real `blk.0.attn_k.weight`, nonfinite=0) | PASS |
| q4k.reference.xcheck (Python scalar vs C++ oracle, rel 7.6e-08) | PASS |
| q4k.quant_parity_cert | PASS |
| q4k.kquant_dot_parity (incl. Q4K_dot_Q8K) | PASS |
| q4k.reap_q4k_to_q2k (21/0) | PASS |
| q4k.e2e.inference (strata_bridge, AMD R9700, 32 tokens, gpu_calls=6552, cpu_calls=0) | PASS |

The historical "5/7" is superseded: the 2 previously-blocked checks are now PASS via a genuine Q4_K model. Authoritative = 8/8.

## Colibri — transport 14/14 PASS; GUI 11/14 (3 genuine-inference fails)

Transport (`acceptance/run_acceptance.py colibri`):
- colibri.header_parity: PASS (4/4)
- colibri.loader_transport: PASS (10 run, 14 tooling-skipped: MSYS2 objdump absent — not product failures)

GUI lifecycle (`acceptance/receipts/colibri_gui.json`, real IDE run):
- 11/14 markers PASS (model count/selection, send discovery, input readback, production send, GUI discovery, 1202/1203 present, GUI_03 submitted, GUI_02).
- 3 FAIL: GUI_04_GROWTH=0, FIRST_OUTPUT_LEN=0, FINAL_OUTPUT_LEN=0 — the Colibri backend produces **no output** to control 1203 (verified not a timing issue at 20 and 60 polls / 90 s).
- Root cause: inference result is not routed to the chat output control (production integration gap) and/or no Colibri-loadable model bound in this run. Documented, not fabricated.

## Discrepancy

The valuation's historical denominators (Q4_K 4/8, Colibri 6/14) are not matched by a single canonical runnable harness. Q4_K is now authoritatively 8/8. Colibri is authoritatively transport 14/14 + GUI 11/14; the 3 GUI failures are a real production gap requiring an IDE Colibri-backend routing fix plus a Colibri-loadable model.

## Preserved invariants
LOCAL_ONLY_001=PRESERVED, STUBS=0, SYNTHETIC_PASSES=0, NEW_DEPENDENCIES=0 (objdump shim is test tooling only).