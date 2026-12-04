# RUNTIME ACCEPTANCE — SPRINT 01/03 (2026-12-04)

Checkpoint: `f2df4433c8` · HW: R9700 + RX 7800 XT · model: TinyLlama 1.1B

## SPRINT 01 — exact failure boundary
| Path | Backend | Result |
|---|---|---|
| Original GGUF, native GPU (T03) | file (GGUFLoader) | **PASS** 8 tokens |
| Transformed Q2_K GGUF, native GPU | file (GGUFLoader) | **PASS** 1/8/32 tokens |
| REAPSELF `.reapsc`, native GPU | **package-direct** (`vwa::PackagePhysicalBackend`) | **HANGS** at generate-stream (>200 s) |
| REAPSELF `.reapsc`, CPU-only | package-direct | earlier exit -1 at generate-stream |

**Root cause (localized):** the **package-direct physical backend** hangs during `generateStream` weight access. Source: `src/deep2/Deep2LivePath_Mech.cpp:53-65` binds `vwa::PackagePhysicalBackend` for `.reapsc`; reads resolve via `PackagePhysicalBackend::Read` → `ReapSelf::PackageReader::readLogicalRange` (`src/deep2/vwa/PackagePhysicalBackend.hpp:41-45`). The file-based GGUF path uses direct mmap and works. Identical exit/hang is NOT proof of a shared root cause with the A01-T02 legacy path — the transformed GGUF (same legacy/generate path) succeeds, so the defect is specific to package-direct weight resolution, not the generate loop itself.

## SPRINT 03 — transformed GGUF acceptance (file path) — PASS
`deep2_production_generate_verify E:\reap_prod\tinyllama\tinyllama-balanced-Q2K.gguf <N> "The capital of France is" R9700`:
- **1 token**: attempts=1 completions=1 publications=1 logical_bytes=20, `PROD_GENERATE generated=1 stop=COMPLETED greedy=1`, exit 0. TOKENS: `29871`.
- **8 tokens**: attempts=8 completions=8 publications=8 logical_bytes=160, 8.53 TPS E2E (decode 21.4), exit 0. TOKENS: `29871 29896 29900 29900 29896 29889 13 29931`.
- **32 tokens**: attempts=32 completions=32 publications=32 logical_bytes=640, 17.5 TPS E2E (decode 25.5), exit 0. TOKENS: `29871 29896 29900 29900 29896 29889 13 29931 536 29892 6171 29892 6171 29892 6171 29892`.
- All: `full_logit=0 unexpected_cpu=0 unexpected_legacy=0`, real R9700, finite outputs, clean process exit.

**The physically quantized model EXECUTES and generates real tokens.** This is genuine U03-D progress for the GGUF artifact.

## REAPSELF package-only acceptance — NOT MET
`rawr-reap reapself forward tinyllama-balanced-Q2K.reapsc` hangs at `Completion plan: ALL_NEEDS_SATISFIED → CALL_GENERATE_STREAM`. external_backing_used=false is set at packaging, but standalone *execution* does not complete. Not claimed as working.

## SPRINT 01/02 — package range reproducer (2026-12-04)
Using the real production `PackageReader::readLogicalRange` via `rawr-reap selfcontained-read-range` on `tinyllama-balanced-Q2K.reapsc`:
- offset 0, 64 B → `REAPSELF_RANGE_FAILED` in **59 ms** (invalid range, fast fail).
- offset 114787712, 64 B → **`REAPSELF_RANGE_OK`**, records=633, hash=1004314206348890978 (valid tensor range, fast, correct).
- `reapself` resolves offset 109380992, external_backing_used=false.
**Conclusion**: entropy reconstruction (`readLogicalRange`) is **NOT** the hang cause — it works fast for valid ranges and fails fast for invalid ones. The >200 s GPU hang and the fast CPU exit -1 are in the **package-direct device/residency integration** (GPU `ReadDevice`/`assembleRangeDevice`/deviceAssembler + ElasticResidency Cold→Warm), not the entropy decoder. Per directive: do NOT optimize entropy until the dominant cost is measured; the dominant cost is outside readLogicalRange.

## Required checkpoint fields
- SOURCE_FILES_MODIFIED: none (diagnosis only; fix is in the package-direct device/residency integration, not yet modified)
- ROOT_CAUSE_IDENTIFIED: package-direct backend hangs in generateStream weight read (PackageReader::readLogicalRange)
- BUILD_RESULT: rawr-reap built OK (prior)
- REPRODUCER_RESULT: transformed GGUF 1/8/32 PASS; REAPSELF package HANGS
- STANDALONE_TOKENS_GENERATED: transformed GGUF 32 (file); REAPSELF 0 (hang)
- SEMANTIC_METRICS_MEASURED: none (needs teacher-forced logit harness; U03-C2/C3)
- NEW_ENCODER_COMBINATIONS_VERIFIED: 0 (U04 not started)
- REGRESSION_RESULTS: 60/60 (encoder 34 + writer 26, prior)
- NEXT_UNFINISHED_TASK: fix PackagePhysicalBackend::Read/readLogicalRange hang; then U03-C2/C3 semantic harness; then U04 encoders