# P01 — MODEL INVENTORY (discovered 2026-12-04)

Discovery scope: `F:\` recursive `*.gguf` (excluding worktrees/backups/3rdparty). Drives present:
C (497.9 GB free) · D (220.6 free) · E (507.2 free) · F (73.6 free) · G (106.8 free).
Source models are **not modified**. F: is the primary model store (`F:\OllamaModels`, `F:\rawrxd\models`).

## P09 first-wave models (all present on F:)
| Model | Source path | Size | Notes |
|---|---|---|---|
| TinyLlama 1.1B | `F:\rawrxd\models\tinyllama-1.1b-chat-v1.0.Q4_K_M.gguf` | 0.62 GB | dense, 201 tensors, 0 experts |
| Gemma3 1B | `F:\rawrxd\gemma3-1b-Q2_K.gguf` | 0.65 GB | dense |
| Llama 3.2 3B | `F:\rawrxd\llama3.2-3b-Q2_K.gguf` (+ Q3_K_S 1.44 GB) | 1.27 GB | dense, 28 layers |
| Phi-3 Mini | `F:\rawrxd\phi3-mini-Q2_K.gguf` / `F:\OllamaModels\Phi-3-mini-4k-instruct-q8_0.gguf` | 1.41 / 2.03 GB | type-11 Q3_K LinearW target |

## Large / MoE models discovered (P10/P11 candidates)
| Model | Path | Size | Shards |
|---|---|---|---|
| GPT-OSS 120B | `F:\OllamaModels\_rawrxd_ws6_links\gpt-oss-120b.gguf` | 60.88 GB | 1 |
| Kimi K2 Instruct (Q4_K_M) | `F:\OllamaModels\Kimi-K2-Instruct-0905-GGUF\Q4_K_M\...` | ~44 GB × 13 | 13 |
| DeepSeek R1 (Q4_K_M) | `F:\OllamaModels\DeepSeek-R1-Q4_K_M(-COMPLETE)\...` | ~36 GB × 11 | 11 (duplicate trees: `-COMPLETE`, `-Recovery`, base) |
| MiniMax M2.7 (Q4_K_M) | `F:\OllamaModels\MiniMax-M2.7-Q4_K_M\...` | ~46 GB × 3 | 3 (+ many REAP16/27/29/32 variants) |
| Qwen3.8-Flash-Next (IQ1_M-M64) | `F:\OllamaModels\Qwen3.8-Flash-Next-GGUF\...` | ~41 GB × 2+ | multi |
| Nemotron 3.5 Lightning 30B | `F:\rawrxd\models\nemotron-3.5-lightning_30b.gguf` | 23.68 GB | 1 (SSM) |
| Nemotron Bolt | `F:\rawrxd\nemotron-bolt.gguf` | 20.51 GB | 1 (SSM) |
| GLM-4.7 Flash (Q4_K_M) | `F:\OllamaModels\GLM-4.7-Flash-GGUF\...` | 16.89 GB | 1 (MoE) |
| Qwen3.6 35B-A3B | `F:\OllamaModels\Qwen3.6-35B-A3B-GGUF\...` | 19.71 GB | 1 (MoE) |
| DeepSeek R1 671B | **not found on F:** as a single 671B GGUF | — | gate G07 remains BLOCKED (no 671B GGUF on disk) |

## Existing REAP artifacts already present (do not duplicate unnecessarily)
`F:\OllamaModels\_REAP16\*` (GLM-4.7-Flash-REAP59, Qwen3.6-35B-A3B-REAP199, MiniMax REAP24), `*-REAP16/27/29/32` MiniMax variants, `F:\rawrxd\evidence\reap_calibration\roundtrip*\llama3.2-3b-Q2_K.reap.gguf`.

## Duplicate / incomplete-shard flags
- DeepSeek R1 Q4_K_M exists in 3 parallel trees (`-COMPLETE`, `-Recovery`, base) — dedupe before processing.
- Several 0-byte / vocab-only stub GGUFs under `wp01_*`, `llama.cpp*`, `RawrXD-production-lazy-init` — ignore (not real models).
- `F:` free space is 73.6 GB — **insufficient** for large-model temp output; P02 must stage large artifacts on D:/E:/G:.

## Method applicability (per architecture)
- Dense (TinyLlama, Gemma3-1B, Llama-3.2-3B, Phi-3-mini): quantization + packaging only; **no** MoE expert reduction.
- MoE (GLM-4.7-Flash, Qwen3.6-35B-A3B, GPT-OSS-120B, Kimi-K2, DeepSeek-R1, MiniMax): expert reduction applicable.
- SSM/Hybrid (Nemotron Bolt, Nemotron 3.5 Lightning): SSM-aware quantization; recurrent-state parity required.