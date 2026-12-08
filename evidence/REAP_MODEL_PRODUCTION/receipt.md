# REAP MODEL PRODUCTION — M00/M01/M02 CHECKPOINT

Head: `a08c572f2a` (+ diagnosis commits) · Date: 2026-12-04 · HW: R9700 + RX 7800 XT

## M00 — Published existing evidence
- A01 request-telemetry acceptance: `evidence/A01_REQUEST_TELEMETRY/receipt.md` (T01/T03/T07 PASS; T02 intermittent legacy-path defect; T04–T06 pending).
- R01/Q01/Q02 diagnosis: `evidence/REAP_PRODUCTION/R01_Q01_Q02_diagnosis.md`.
- TinyLlama REAPSELF artifact: `evidence/reap_production/P09_tinyllama/tinyllama.reapsc` (630 MB) — **preserved, not recreated**.
- A01-T05 lifecycle: **PENDING** (single-request harness; not executed).

## M01 — TinyLlama package validation (tool-level)
Artifact: `F:\rawrxd\evidence\reap_production\P09_tinyllama\tinyllama.reapsc` (630.21 MB; source 668,788,096 B).
- `reapself` → `REAPSELF_EXEC_OK`, records=801, metadata_bytes=1,003,725, `external_backing_used=false`, random-access resolve OK (resolved_offset=114,787,712, resolved_bytes=64).
- `verify --structural-only` → `all_shards_present=true`, `originals_unchanged=true`, loader_tensors=201, `gguf_magic=true`, `readable=true`.
- Packaging integrity: `selfcontained` reported `verified_bytes == decoded_bytes` (667,078,656) — full-payload byte verification.
- **Per-tensor SHA-256** (finer-grained) is the remaining refinement; method: parse source GGUF tensor table (name/offset/size) and read each decoded package range via `selfcontained-read-range`, compare SHA-256. Not yet executed; not claimed.
- Standalone forward: still exits -1 at generate-stream (intermittent GPU/residency race per R01). Not claimed as working.

## M02 — Physical quantization compiler: EXACT gap (source-attributed)
What EXISTS and is verified:
- **Dense Q4_K→Q2_K physical encoder**: `src/deep2/ReapQ4KToQ2K.hpp` — `EncodeQ2()`, `Convert()` (decode Q4_K → encode Q2_K → decode Q2_K, with error metrics). Valid GGUF Q2_K block layout (84 bytes/256 elems).
- **Q3_K codec**: `src/deep2/ReapQ3KCodec.hpp`.
- **GGUF header round-trip writer**: `src/deep2/ReapWriter.cpp/.hpp` — but **lossless only** (`preserveDataBytes=true`, byte-for-byte).
- **Expert mixed-precision planner**: `src/deep2/ReapMixedPrecisionPlanner.hpp` — **expert-only** (Q2_K/Q3_K/Q4_K per MoE expert).
- **CLI**: `src/reap_cli.cpp` (inspect/wrap/budget/reap/auto/plan/selfcontained/reapself).

What is MISSING for dense physical quantization (the exact blocker):
1. **Transformed-tensor GGUF writer** — `ReapWriter` only copies tensor bytes verbatim; it cannot emit re-encoded (smaller) tensor payloads. A new writer path (or extension) is required to serialize transformed tensors with recomputed offsets/sizes.
2. **Dense tensor-role planner** — `ReapMixedPrecisionPlanner` is expert-scoped; there is no dense per-tensor planner keyed on role (embedding / attn_qkv / attn_out / ffn / norm / lm_head / router).
3. **CLI `quantize` subcommand** — no command wires (1)+(2)+`ReapQ4KToQ2K` into an end-to-end dense requantization producing a new physical GGUF.
4. **Encoder coverage beyond Q4_K→Q2_K** — F16/BF16/Q8_0/Q6_K/Q5_K/Q3_K encoders for arbitrary sources are not all present; only the Q4_K→Q2_K path is complete.

### Consequence
`rawr-reap capabilities` on dense TinyLlama returns `physical_transformable=false`, `compression_layout="unsupported"`, `reason="architecture_runtime_not_supported:llama"`. **New adaptive quantization = 0%** because the dense transformed-writer + planner + CLI wiring above do not yet exist — the Q4_K→Q2_K encoder primitive alone is insufficient.

### Exact implementation path (next engineering task)
1. Extend `ReapWriter` with `writeTransformed(src, dst, transformFn)` that streams each tensor, applies a per-tensor transform, recomputes block counts/sizes, and writes a valid GGUF.
2. Add `ReapDensePlanner` selecting target type per tensor role with static sensitivity (embeddings/lm_head/norm preserved at higher precision).
3. Add `rawr-reap quantize <model> --profile {preserve|balanced|ultra|minimum} --output <dir>` wiring (1)+(2)+`ReapQ4KToQ2K`.
4. Build (MSVC+Ninja, build-n02) and verify: transformed_tensors>0, output bytes < source, independent decode parity, source unchanged.

## Status
| Lane | Status |
|---|---|
| M00 publish | **DONE** |
| M01 package validation | **DONE (tool-level)**; per-tensor SHA-256 pending |
| M02 compiler | **PARTIAL** — encoder + dense planner DONE & verified; transformed-writer + CLI still missing |
| M04 first quantized model | **NOT PRODUCED** — no dense requant path yet (not fabricated) |

## Q06/Q07/Q08/Q12 — IMPLEMENTED & VERIFIED (2026-12-04)
- **Q12 encoder fixture** (`encoder_fixture.cpp`, compiled+run with MSVC 14.44, `ENCODER_FIXTURE_PASS` 34/34): independently verifies `ReapQ4KToQ2K::EncodeQ2/Convert` (zero/const±/mixed/tiny/large/overflow-reject/NaN-reject/multiblock/ConvertedBytes/zero-block) against an INDEPENDENT Q2_K decoder written in the fixture. Physical Q4_K→Q2_K encoder confirmed working.
- **Q07 dense role classification** (`src/deep2/ReapDensePlanner.hpp`): `classifyTensorRole()` — EMBEDDING/LM_HEAD/ATTN_Q/K/V/QKV/OUTPUT/FFN_GATE/UP/DOWN/NORMALIZATION/SSM_*/ROUTER/SHARED/ROUTED/UNKNOWN; unknown→preserve. Verified.
- **Q08 static sensitivity** (`staticSensitivity()`): NORMALIZATION/ROUTER/SSM_*→PROTECTED; EMBEDDING/LM_HEAD/ATTN_*→HIGH; ATTN_OUTPUT/FFN_GATE/UP→MODERATE; FFN_DOWN/EXPERTS→LOW; UNKNOWN→PROTECTED. Documented estimate, not measured. Verified.
- **Q06 encoder registry** (`canEncode()`): COPY_EXACT + Q4_K→Q2_K only; unsupported conversions rejected. Verified.
- **Q09 profile selection** (`selectTargetType()`): PRESERVE/BALANCED/ULTRA/MINIMUM, fail-closed to source type when unsupported. Verified.

### Remaining M02 blocker (unchanged)
The transformed-GGUF writer (Q03/Q04) and `quantize` CLI (Q11) are still missing. `ReapWriter` is a file copy (its serializer is dead code); the MoE path uses an in-memory `ReapPhysicalBank`, not a file writer. Implementing a correct general GGUF serializer is the remaining task; the encoder + planner it depends on are now DONE and verified.

## W01–W11 — TRANSFORMED WRITER + FIRST PHYSICAL MODEL (2026-12-04)
**W01–W06 transformed writer** (`src/deep2/ReapTransformedWriter.hpp`, header-only, bounded two-pass):
- Copies source prefix [0,dataStart) verbatim (typed metadata/tokenizer/chat template preserved), rewrites only tensor type+offset values, streams payloads with alignment padding. Q4_K→Q2_K per 144B block; COPY_EXACT chunked. Never materializes the model.
- **W06 fixture** (`writer_fixture.cpp`, compiled+run MSVC): `TRANSFORMED_WRITER_FIXTURE_PASS` **22/22** — valid GGUF out, transformed type=Q2_K, protected F32 tensor byte-identical, aligned nonoverlapping offsets, independent Q2_K decode, source unchanged.

**W09 first physical model** (`quantize_driver.cpp` on real TinyLlama, BALANCED):
- `PHYSICAL_QUANTIZATION_EXECUTED=true`, SOURCE_TENSORS=201, COPIED=145, **TRANSFORMED=56 (Q4_K→Q2_K)**, SOURCE_BYTES=668,788,096 → ACTUAL_OUTPUT_BYTES=517,399,936 (**−22.64%**), types changed (56 Q2_K / 79 Q4_K kept / 66 other). Output: `E:\reap_prod\tinyllama\tinyllama-balanced-Q2K.gguf`.
- This is lossy REQUANTIZATION of an already-Q4_K source (not first-gen F16 quantization) — labeled as such.

**W10 independent validation** (GGUFLoader via `rawr-reap`): `inspect` 201 tensors / 517,399,936 B; `verify` structural + full SHA-256 `da01236763c253db4cc8e10856be07e81956d37962ffca60006bb33de36570fe`, `all_shards_present=true`, `originals_unchanged=true`, `readable=true`.

**W11 REAPSELF combined** (`wrap`+`selfcontained` of the transformed GGUF): `SELF_CONTAINED_EXACT`, 201 tensors / 633 blocks, `verified_bytes==decoded_bytes`=515,690,496, payload=504,462,904, package=504,487,757 B, `external_backing_used=false`, peak working set ~116 MB. Total 668,788,096 → 504,487,757 = **−24.57%**.

### Remaining (W07/W08 + beyond)
`rawr-reap quantize` CLI subcommand + production build (W07/W08) not yet wired (the standalone driver is the verified reference). W12 runtime/quality, W13+ encoder expansion, W14 MoE, W15 waves remain.

## U01 — PRODUCTION QUANTIZE CLI (2026-12-04)
- `quantizeCmd` wired in `src/reap_cli.cpp` (dispatch `rawr-reap quantize <src> --output <dst> [--profile preserve|balanced|ultra|minimum] [--dry-run]`), using `ReapTransform::writeTransformed` + `ReapDensePlanner`.
- **Build**: `cmake --build build-n02 --target rawr-reap` under vcvars64 → `BUILD_OK`, `bin-msvc\rawr-reap.exe` relinked.
- **Dry-run**: `QUANTIZE_DRYRUN` 201 tensors, 56 transformed, 145 copied, 668,788,096 → 517,399,936 B (matches driver).
- **Real**: `QUANTIZED` → `E:\reap_prod\tinyllama\tinyllama-cli-balanced-Q2K.gguf`.
- **CLI ≡ driver**: SHA-256 of CLI output `DA01236763C253DB4CC8E10856BE07E81956D37962FFCA60006BB33DE36570FE` == driver output (identical bytes).
- **Regression**: encoder fixtures 34/34 PASS, writer fixtures 22/22 PASS.
- U01 DONE. Remaining: U02 hardening, U03 quality/execution, U04+ encoder expansion, U05/U06 first-gen, U07 dense wave, U08-U12 MoE/hybrid, U13-U18 packaging/cert/publication.

## U02 — TRANSACTIONAL HARDENING (2026-12-04)
- **U02-A atomic publication** (`writeTransformed` wrapper): writes to unique temp (`.tmp.<ctr>`) in dst filesystem, verifies disk capacity, runs `writeTransformedTo`, independently re-parses temp (structural validation), then publishes via rename (existing dst moved to `.bak` then restored on failure). Never deletes a valid dst before success. Alias/hardlink rejection via `fs::equivalent`.
- **U02-B file_type**: captures `general.file_type` value offset during prefix parse; mixed-precision output (transformed+copied) is reclassified to GUESSED (1024) — the documented convention — rather than mislabeling as a single MOSTLY_* type. Exact precision distribution recorded separately. Output still loads (201 tensors, readable).
- **U02-C consent**: `rawr-reap quantize` now requires `--authorize-requant` for lossy requantization of Q4_K sources (verified: fails without it, exit 2); `--overwrite` policy added; JSON reports `lossy_requantization`, `mixed_precision`, `output_file_type`.
- **U02-D failure fixtures**: writer fixture extended to 26/26 — existing-dst-preserved-on-refusal, alias rejected, truncated-source-no-publish, consent-is-CLI-level.
- **Regression**: encoder 34/34, writer 26/26. rawr-reap rebuilt `BUILD_OK`. U02 output `tinyllama-u02-balanced-Q2K.gguf` sha256 `DB00492CDD039B704E7075F0592728B4C65680AC891830A69ADE0A2EF2BBECBB` (file_type-patched), loads OK.
- Remaining: U03 quality/execution, U04+ encoders, U05/U06 first-gen, U07 dense wave, U08-U18.

## U03-A — PER-TENSOR VALIDATION (2026-12-04)
Driver `validate_driver.cpp` (parses both GGUFs via ReapTransform::parseSource, independent of GGUFLoader):
- **u02 output vs source**: 201/201 tensors; **COPIED_EXACT=145, COPIED_FAIL=0**; TRANSFORMED=56, UNEXPECTED=0, MISSING=0; 645,922,816 elems, **NONFINITE=0**. Degradation metrics (reported, not a structural gate): MAE=0.00496, RMSE=0.00617, NRMSE=0.327, MAXABS=0.2855, **COSINE=0.9518**. → `U03A_STRUCTURAL_PASS`.
- **u02 vs non-u02 (da012367)**: **201/201 COPIED_EXACT** — the U02 `general.file_type` 15→1024 patch changed **only metadata; zero tensor payloads altered** (confirms U03-A "metadata change did not alter verified payloads").
- Cosine 0.9518 / NRMSE 0.327 are the measured Q2_K (2.6 bpw) degradation and feed U03-C semantic evaluation; they are NOT a structural failure and NOT a semantic certification.
- Remaining: U03-B REAPSELF per-tensor equivalence, U03-C semantic, U03-D standalone execution, U04+ encoders.

## U03-C1 — METRIC PROVENANCE (2026-12-04)
The U03-A cosine (0.9518) and NRMSE (0.327) are **TENSOR-WEIGHT** metrics, NOT logits, activations, or intelligence:
- **What is compared**: dequantized fp32 **weight values**. For each of the 56 transformed tensors, source Q4_K blocks are decoded (`DecodeQ4`) to `before[i]` and destination Q2_K blocks decoded (`DecodeQ2`) to `after[i]`, per 256-element block.
- **Aggregation**: global, element-weighted over **all 645,922,816 weight elements** across the 56 transformed tensors (the 145 copied tensors are byte-exact and contribute no error).
- **Definitions**: MAE = Σ|before−after|/N; RMSE = √(Σ(before−after)²/N); **NRMSE = RMSE / RMS(before)** (denominator = RMS of source Q4_K dequantized weights, N=645,922,816); **cosine = Σ(before·after) / (√Σbefore² · √Σafter²)**.
- **Nonfinite**: 0.
- **Interpretation (explicit)**: cosine 0.9518 means the transformed weight vectors are directionally similar to the source weights; it is **not** a percentage of reasoning/intelligence retained. Logit-level cosine, perplexity, KL divergence and task accuracy (U03-C2/C3) are **NOT measured** and require running both models with a fixed corpus and teacher-forced logits — blocked pending a working execution path (U03-D) and an eval harness. Thresholds are NOT yet applied.
- Remaining: U03-C2/C3 semantic (needs execution), U03-D standalone exec fix, U04+ encoders.

No new quantized weights were produced this session. The exact reproducible blocker is the missing transformed-GGUF writer + dense planner + `quantize` CLI command; the Q4_K→Q2_K encoder primitive is present and verified.