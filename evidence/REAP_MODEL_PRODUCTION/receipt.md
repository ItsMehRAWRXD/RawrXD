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
| M02 compiler | **BLOCKED** — exact gap above; encoder exists, writer/planner/CLI missing |
| M04 first quantized model | **NOT PRODUCED** — no dense requant path yet (not fabricated) |

No new quantized weights were produced this session. The exact reproducible blocker is the missing transformed-GGUF writer + dense planner + `quantize` CLI command; the Q4_K→Q2_K encoder primitive is present and verified.