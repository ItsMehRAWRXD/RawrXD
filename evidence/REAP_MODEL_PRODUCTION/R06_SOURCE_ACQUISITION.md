# R06 — ORIGINAL HIGH-PRECISION SOURCE ACQUISITION (2026-12-04)

## R06-A — ACQUIRED (DONE)
- **Source**: `E:\reap_prod\sources\tinyllama-original\model.safetensors`
- **Provenance**: HuggingFace `TinyLlama/TinyLlama-1.1B-Chat-v1.0` @ `main`
- **Size**: 2,200,119,864 bytes (2.049 GB)
- **SHA-256**: `6E6001DA2106D4757498752A021DF6C2BDC332C650AAE4BAE6B0C004DCF14933`
- **Precision**: **BF16** — 201 tensors, all `dtype=BF16` (verified by parsing the safetensors header; header=23,088 bytes; e.g. `lm_head.weight` shape [32000,2048]). This is genuine original high-precision weights, NOT dequantized Q4_K.
- **Accompanying files**: `config.json` (608 B), `tokenizer.json` (1,842,767 B), `tokenizer.model` (499,723 B), `special_tokens_map.json` (551 B), `generation_config.json` (124 B).
- **Storage**: E: (503.7 GB free before download). F: avoided for active production.

## R06-B — PRECISION-PRESERVING INGESTION (BLOCKED)
- **Blocker (exact)**: this environment has **no Python runtime** (`python` resolves to the Microsoft Store stub, not an interpreter) and **no vendored `convert_hf_to_gguf.py`** in `3rdparty/llama.cpp`. Therefore BF16 safetensors → GGUF cannot be executed via the canonical converter.
- **What a fix requires**: either (a) a Python 3.11 environment with `torch`+`safetensors`+`numpy` and the llama.cpp converter, or (b) a from-scratch C++ BF16-safetensors→GGUF converter implementing the HF→GGUF tensor-name mapping (e.g. `model.embed_tokens.weight`→`token_embd.weight`, `model.layers.N.self_attn.q_proj.weight`→`blk.N.attn_q.weight`, `lm_head.weight`→`output.weight`, etc.) plus metadata reconstruction. Option (b) is a substantial, high-risk implementation and was NOT attempted this session to avoid emitting an invalid GGUF.
- **Not done**: no first-generation BALANCED/ULTRA artifact produced (blocked at ingestion). No dequantized-Q4_K-as-F16 misrepresentation.

## Required checkpoint fields
- ORIGINAL_SOURCE_ACQUIRED=YES (BF16 safetensors, 2.049 GB)
- SOURCE_PROVENANCE=HuggingFace TinyLlama/TinyLlama-1.1B-Chat-v1.0 @ main
- SOURCE_PRECISION=BF16 (201 tensors)
- SOURCE_BYTES=2200119864
- SOURCE_SHA256=6E6001DA2106D4757498752A021DF6C2BDC332C650AAE4BAE6B0C004DCF14933
- BALANCED_ARTIFACT=NONE (blocked at R06-B)
- ULTRA_ARTIFACT=NONE
- GENERAL_CONVERT_TENSORS=N/A (no GGUF source yet)
- REAPSELF_ARTIFACT=NONE
- RATE_DISTORTION_STATUS=pending source GGUF
- SEMANTIC_STATUS=unmeasured
- STANDALONE_EXECUTION_STATUS=package-direct hang (unchanged)
- NEXT_UNFINISHED_TASK=provide Python+converter OR implement C++ BF16-safetensors→GGUF converter, then R07 first-gen production