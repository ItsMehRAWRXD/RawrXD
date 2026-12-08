# P09 — TINYLLAMA 1.1B PRODUCTION RECEIPT

- **Source:** `F:\rawrxd\models\tinyllama-1.1b-chat-v1.0.Q4_K_M.gguf` (668,788,096 bytes; 201 tensors; 1 shard; dense, 0 experts)
- **Tool:** `build-n02\bin-msvc\rawr-reap.exe` (built 2026-12-03 15:24)
- **Output dir:** `F:\rawrxd\evidence\reap_production\P09_tinyllama\`
- **Source model preserved unchanged** (no `--authorize-rewrite`).

## Pipeline executed (real)
1. `inspect` → `{"shards":1,"tensors":201,"bytes":668788096,"expert_tensors":0}` — dense confirmed.
2. `wrap --output tinyllama.reap.json` → `{"status":"WRAPPED","format":"REAP-ROM","tensors":201,"weights_copied":false}` (bounded, metadata-only).
3. `selfcontained --output tinyllama.reapsc` →
   `{"status":"SELF_CONTAINED_EXACT","tensors":201,"blocks":801,"decoded_bytes":667078656,"verified_bytes":667078656,"payload_bytes":659784486,"package_bytes_estimate":659814211,"block_bytes":1048576,"peak_working_set_bytes":123854848,"external_backing_used":false,"weights_copied":false}`

## Artifact
| File | Size |
|---|---|
| `tinyllama.reap.json` (ROM manifest) | 1.6 MB |
| `tinyllama.reapsc` (standalone REAPSELF package) | 630.21 MB |

## Independent structural validation — **PASS**
- `verified_bytes == decoded_bytes` (667,078,656) — full payload verified.
- `external_backing_used=false` — standalone (no original GGUF required).
- `peak_working_set_bytes` ≈ 118 MB — bounded-memory packaging.
- Package loads direct: `[Deep2Engine] physical backend bound: package-direct`; tokenizer loads (vocab=32000, merges=61249); arch parsed (`llama hidden=2048 layers=22 heads=32 kvHeads=4 vocab=32000`).

## Standalone execution — **FAIL (runtime, both GPU and CPU)** (exit -1)
- `reapself forward` (GPU, R9700) and CPU-only (`RAWR_REAP_CPU_ONLY=1`) both terminate abnormally (exit -1) at the generate-stream stage (`NEXT_ACTION=CALL_GENERATE_STREAM` → exit -1), after successful load and prefill-begin.
- This matches the repository's own closure status: **"GGUF done; standalone PENDING."** Standalone *execution* is not yet functional and is **not claimed**.

## Ledger
| Stage | Status |
|---|---|
| OFFLINE_TRANSFORMATION | **PASS** (real .reapsc produced) |
| STRUCTURAL_VALIDATION | **PASS** (byte-exact, bounded, standalone) |
| REAPSELF_PACKAGING | **PASS** (external_backing_used=false) |
| STANDALONE_EXECUTION | **FAIL** (generate-stream exit -1) |
| SEMANTIC_QUALITY | NOT RUN (blocked by execution failure) |

**P09 TinyLlama: offline artifact + structural validation complete; standalone execution blocked by a real runtime defect.** No quality or execution numbers were fabricated.