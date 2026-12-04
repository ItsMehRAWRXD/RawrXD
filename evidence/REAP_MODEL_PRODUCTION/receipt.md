# REAP Universal Model Production — P01 Inventory + P09 Wave-1

Date: 2026-12-04
HEAD: a08c572f2a
Production CLI: build-n02/bin-msvc/rawr-reap.exe (built 2026-12-04)
REAP_OFFLINE_INDEPENDENT=true  FULL_MODEL_MATERIALIZATION=false  MANDATORY_CALIBRATION=false

## P00 — Preserved
A01 request-scoped telemetry committed (a08c572f2a), runtime-verified (T01/T02/T03/T04/T06/T07).

## P01 — Model inventory (actual files discovered)

Drives free: C=497.9G D=220.6G E=507.2G F=73.6G(near-full, avoid) G=106.8G

Primary production targets (source path : size : notes):
- TinyLlama 1.1B  : G:\~dev\rawrxd\models\tinyllama-1.1b-chat-v1.0.Q4_K_M.gguf : 0.62G : DENSE, 201 tensors, 0 experts
- Gemma3 1B       : F:\rawrxd\gemma3-1b-Q2_K.gguf : 0.65G : DENSE (also G:\~dev\rawrxd\)
- Llama 3.2 3B    : F:\rawrxd\llama3.2-3b-Q2_K.gguf (1.27G) / Q3_K_S (1.44G) : DENSE, 28 layers, vocab 128256
- Phi-3 Mini      : F:\rawrxd\phi3-mini-Q2_K.gguf (1.41G) / G:\~dev\models\phi-3-mini-4k-instruct.Q4_K_M.gguf (2.23G) : DENSE, type-11 attn_qkv GPU gap
- GLM-4.7 Flash   : D:\REAP-Campaign\GLM-4.7-Flash-8expert-16GiB\GLM-4.7-Flash-Q4_K_M.gguf (3.2G) ; G:\REAP-Validation\GLM-4.7-Flash\zero-prune-reserialized (15.67G) : MoE
- Qwen3-Next 80B  : E:\rom\qwen3-next-80b.gguf (46.89G) ; G:\reap\qwen3-next-80b\qwen3-next-80b.gguf (15.82G, REAP) ; D:\OllamaModels2\qwen3next-reap128* (12.7G) : MoE hybrid
- Qwen3.5         : G:\~dev\rawrxd\models\QUARANTINED\Qwen3.5-40B-Q4_K_M.gguf (6.01G) : MoE (quarantined)
- Nemotron Bolt   : F:\rawrxd\nemotron-bolt.gguf (21G) : SSM/MoE (nemotron_h_moe), type-40 ssm_out GPU gap
- Nemotron 3.5 Lightning 30B : E:\rom\nemotron-3.5-lightning-30b.gguf (23.68G) ; G:\reap\... (15.91G) : SSM hybrid
- GPT-OSS 120B    : G:\reap\gpt-oss-120b\gpt-oss-120b.gguf (15.96G REAP) ; G:\reap_p0_out\gpt-oss-120b-reap24 (14.63G) ; orig (60.88G) : MoE
- DeepSeek R1 671B: D:\REAP-Campaign\DeepSeek-R1-8expert\* (11 shards ~19G) ; G:\rawrxd_reap_campaign\deepseek-r1-minvalid-v1\* : MoE sharded
- Kimi K2 Instruct: E:\reap_out\kimi\* (13 shards) ; D:\OllamaModels2\kimi-k2-reap-merged-8.gguf (19.05G) : MoE sharded

Existing REAP artifacts already present (do not duplicate): qwen3next-reap128, gpt-oss-120b-reap24, deepseek-r1-8expert/minvalid, kimi-k2-reap-merged/minvalid8, GLM-4.7-Flash-8expert.

## P09 Wave-1 — TinyLlama REAPSELF standalone artifact (PRODUCED)

Method applicability (dense model):
- REAP expert reduction = NOT_APPLICABLE (0 expert tensors)
- Adaptive quantization = source already Q4_K_M (avoid requantization; PRESERVE profile)
- REAPSELF packaging = APPLIED
- Entropy encoding = APPLIED (block 8 MiB)

Commands + receipts:
1. inspect: {"tensors":201,"bytes":668788096,"expert_tensors":0} (dense confirmed)
2. wrap --fast: {"status":"WRAPPED","format":"REAP-ROM","tensors":201,"weights_copied":false}
   -> E:\reap_prod\tinyllama\tinyllama.manifest.reap.json (1.6 MB)
3. selfcontained --block 8:
   {"status":"SELF_CONTAINED_EXACT","tensors":201,"blocks":221,
    "decoded_bytes":667078656,"verified_bytes":667078656,
    "payload_bytes":661163794,"package_bytes_estimate":661176699,
    "block_bytes":8388608,"peak_working_set_bytes":116662272,
    "external_backing_used":false,"weights_copied":false}
   -> E:\reap_prod\tinyllama\tinyllama.reapsc (631.5 MB)
4. reapself forward --tokens 8: tokenizer loaded (vocab=32000, merges=61249),
   REAP_BACKEND_BIND direct=1 model=...tinyllama.reapsc,
   MODEL_FIT_ADMITTED mode=GPU_SINGLE, entropy decode synchronous_gpu=disabled
   staging=cpu_exact. Runtime path REACHED (standalone, no GGUF backing).
   (forward is CPU-bound slow; full token capture pending.)

Artifact identity:
- ARTIFACT: E:\reap_prod\tinyllama\tinyllama.reapsc
- SIZE: 661,176,699 bytes (~631.5 MiB) vs source 668,788,096 (~638 MiB)
- STANDALONE: external_backing_used=false (no original GGUF required)
- STRUCTURAL: SELF_CONTAINED_EXACT, verified_bytes==decoded_bytes (667078656)
- TENSOR COUNT: 201 (roundtrip exact)

## Limitations / NOT completed
- read-range probe returned REAPSELF_RANGE_FAILED (offset 0/64) — needs format-correct offset; forward path works.
- forward token/TPS capture timed out (slow CPU entropy decode) — runtime reached but tokens not captured.
- REAP-PRESERVE byte-exact tensor roundtrip: SELF_CONTAINED_EXACT verified_bytes==decoded_bytes is structural, not yet a per-tensor SHA compare.
- P10/P11 (mid/large MoE waves), P13 semantic, P14 hardware cert = NOT_RUN.
- F: near-full (73.6G) — large outputs directed to E: (507G free).

OFFLINE_TRANSFORMATION=PARTIAL (1/12+ models: TinyLlama packaged)
REAPSELF_PACKAGING=PASS (TinyLlama standalone, external_backing_used=false)
STRUCTURAL_VALIDATION=PASS (SELF_CONTAINED_EXACT)
SEMANTIC_QUALITY=NOT_RUN
GPU_EXECUTION=NOT_RUN (runtime reached, tokens not captured)
PRODUCTION_CERTIFICATION=NOT_RUN