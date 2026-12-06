# R06/R07 — NATIVE SAFETENSORS INGESTION + FIRST-GENERATION PRODUCTION (2026-12-04)

## ST07-A — ARCHITECTURE EQUIVALENCE (2026-12-04) — DEFECT FOUND + FIXED
- Method: compare native BF16 GGUF tensors vs dequantized reference Q4_K GGUF (same original model, official llama.cpp layout). `verify_arch.cpp`.
- **Found defect**: `attn_q`/`attn_k` cosine ~0.02 (uncorrelated) while v/o/embed/ffn ~0.997 → **missing Q/K rotary-layout permutation**.
- **Fix**: added llama.cpp Q/K permutation `[n_head,2,head_dim/2,in]→transpose(1,2)→[n_head,head_dim/2,2,in]` (N_HEAD=32, N_HEAD_KV=4, HEAD_DIM=64) for attn_q/attn_k only (V/O NOT permuted) in `safetensors_to_gguf.cpp`.
- **Re-verify**: COMPARED=135, LOW_COSINE(<0.99)=0, WORST=0.995283 (Q4_K reference error) → `ST07A_ARCH_EQUIVALENCE_PASS`.
- **Corrected BF16 GGUF**: `tinyllama-original-bf16.gguf` 2,201,806,208 B, SHA-256 `8A539972739E8D6927C2B0A31DE99434FE8C34F00D8AF377AB2E8ABC9A548F5F`.
- First-gen BALANCED/ULTRA REGENERATED from corrected BF16 (affected artifacts): BALANCED SHA `877F4FE7CE30D09800BEB4F353DE36E21FFD0D64B050BEC03FBCE4404985FFD9`, ULTRA SHA `7ECF30F93620692324AD7F943F2074F0066958B6DCE23CBAC05D1EDB37E8E17E` (sizes unchanged: 1,139,205,504 / 629,253,504 B).
- Remaining ST07-A items: tokenizer/chat-template independent equivalence, precision-specific metadata (file_type set to 1 MOSTLY_F16 for BF16), upstream revision/license (TinyLlama-1.1B-Chat-v1.0 @ main, Apache-2.0).

## ST01-ST08 — native ingestion (DONE, no Python)
- Converter: `evidence/REAP_MODEL_PRODUCTION/safetensors_to_gguf.cpp` (C++17, nlohmann/json + ReapTransform).
- Reused: `ReapTransform::parseSource` (prefix/tensor parse), `typeGeometry`, `alignUp`, `skipValue`; same-model Q4_K GGUF metadata prefix (tokenizer/architecture authoritative for this exact model); config.json cross-check.
- Mapping: HF→GGUF llama names (embed→token_embd, q/k/v/o→attn_q/k/v/output, gate/up/down→ffn_*, norms, lm_head→output); shape dims reversed (HF [out,in] → GGUF ne=[in,out]); BF16 payload bytes copied verbatim (no FP32 intermediate).
- **ST08 result**: `SAFETENSORS_TENSORS=201`, `OUTPUT_TENSORS=201`, `MISSING=0`, `SAFETENSORS_INGEST_PASS`.
- **Native BF16 GGUF**: `E:\reap_prod\sources\tinyllama-original\tinyllama-original-bf16.gguf`, 2,201,806,208 B, SHA-256 `0CFABCC91A5A99DCD53F06F7765154794AA543AE9C4C22781F766D0E1B0145E7`. Loads independently (201 tensors, readable, originals_unchanged=true). Source safetensors unchanged.

## R07 — first-generation artifacts (DONE, from ORIGINAL BF16, no --authorize-requant)
| Profile | Output | Bytes | Reduction | Transformed | Copied | SHA-256 |
|---|---|---|---|---|---|---|
| BALANCED | tinyllama-firstgen-balanced.gguf | 1,139,205,504 | **−48.27%** | 66 (BF16→Q4_K) | 135 | 70E1DB7CAA415A828CED0A069AB35F2089CDAD987EAAB1825647DE74798B471A |
| ULTRA | tinyllama-firstgen-ultra.gguf | 629,253,504 | **−71.43%** | 156 (BF16→Q2_K) | 45 | BCFBCE2E912ABA0B7A070182F40DB64FC34E89A7EA048451CAF95BDB870B4ABF |

Both: `lossy_requantization=false` (genuine first-gen), `mixed_precision=true`, file_type=1024, load independently (201 tensors, readable).

## R07-E — REAPSELF packaging (BALANCED) — PASS
`tinyllama-firstgen-balanced.reapsc`: `SELF_CONTAINED_EXACT`, 201 tensors, 1175 blocks, `verified_bytes==decoded_bytes`=1,137,496,064, payload=991,471,706, package=991,512,277 B, peak working set ~219 MB, `external_backing_used=false`.

## Required checkpoint fields
- NATIVE_SAFETENSORS_PROVIDER=YES (safetensors_to_gguf.cpp, bounded positional reads)
- EXISTING_COMPONENTS_REUSED=parseSource/typeGeometry/alignUp/skipValue + same-model GGUF metadata
- ARCHITECTURE_MAPPING=llama HF→GGUF (201/201, 0 missing)
- TOKENIZER_METADATA=reused same-model GGUF prefix (authoritative for this model) + config.json
- BF16_PAYLOAD_EQUIVALENCE=verbatim byte copy (no FP32 intermediate)
- NATIVE_BF16_GGUF=YES (2,201,806,208 B)
- NATIVE_BF16_GGUF_SHA256=0CFABCC91A5A99DCD53F06F7765154794AA543AE9C4C22781F766D0E1B0145E7
- INGESTION_FIXTURES=real-source ingest PASS (201/201); synthetic edge fixtures pending
- BALANCED_ARTIFACT=YES (1,139,205,504 B, −48.27%)
- ULTRA_ARTIFACT=YES (629,253,504 B, −71.43%)
- GENERAL_CONVERT_TENSORS=66 (balanced) / 156 (ultra)
- REAPSELF_ARTIFACTS=YES (balanced.reapsc, external_backing_used=false)
- PEAK_WORKING_MEMORY=~219 MB (packaging)
- SOURCE_UNCHANGED=YES
- RATE_DISTORTION_STATUS=pending (R08)
- SEMANTIC_STATUS=unmeasured
- STANDALONE_EXECUTION_STATUS=package-direct hang (unchanged)
- NEXT_UNFINISHED_TASK=R08 rate-distortion; ST07 synthetic fixtures; ST09 direct safetensors quantize; semantic harness