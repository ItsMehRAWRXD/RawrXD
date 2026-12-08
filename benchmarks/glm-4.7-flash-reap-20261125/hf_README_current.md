---
license: mit
library_name: gguf
base_model: zai-org/GLM-4.7-Flash
tags:
- gguf
- gguf-v3
- deepseek2
- moe
- reap
- pruned
- 30b
---

# GLM-4.7-Flash (REAP-pruned, GGUF)

REAP-pruned / reserialized build of **GLM-4.7-Flash** (`Zai org_GLM 4.7 Flash`, ~30B
MoE) exported to **GGUF v3**. The model uses the `deepseek2` (DeepSeek-V2-style MoE)
architecture.

## Files

| File | Format | Size | Tensors |
|------|--------|------|---------|
| `GLM-4.7-Flash.reap.gguf` | GGUF v3 | ~15.7 GB (16,820,690,400 bytes) | 844 |

## Provenance

- **Base model:** `zai-org/GLM-4.7-Flash`
- **Source transformer (sha256):** `5d3c029259a97def543dd99555583cc0eeee067c34fd5713730ac518792eb6a8`
- **Tool:** REAP prune / reserialize pipeline
- **Exported:** GGUF v3, `general.architecture = deepseek2`

## Usage

Load with any GGUF v3-compatible runtime (e.g. llama.cpp):

```bash
llama-cli -m GLM-4.7-Flash.reap.gguf -p "Hello" -n 128
```

## Notes

This is an experimental REAP-pruned build. Validate outputs against the base model
for your workload before production use.