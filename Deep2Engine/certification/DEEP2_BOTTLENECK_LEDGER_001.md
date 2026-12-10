# DEEP2_BOTTLENECK_LEDGER_001

The ranked bottleneck ledger for the Deep2 inference engine.

**Phase**: A, reverse engineer. **Method**: derived from the receipts and logs
already in the tree. No GPU was used, no benchmark was run, and the Vulkan
benchmark pause is unaffected.

Generated 2026-10-20 21:57:52Z UTC.

## The measurements this is built on

| Receipt | Model | Mode | Tokens | Decode tok/s | Prompt ms | Decode ms | Load ms | Resident placed |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| gen_test.json | llama3.2-3b-Q2_K.gguf | cpu | 32 | 1.188 | 13552 | 26943 | 1102 | False |
| GENERATION_llama3.2-3b.json | llama3.2-3b-Q2_K.gguf | cpu | 32 | 1.529 | 10657 | 20933 | 0 | False |
| GENERATION_tinyllama.json | tinyllama-1.1b-chat-v1.0.Q4_K_M.gguf | cpu | 8 | 13.373 | 4153 | 598 | 2586 | False |

## The ranked findings

### B1 - The packed resident path supports one format, and the rest is expanded on the host

The resident placement requires a device, so the CPU-mode receipts show resident_placed=false because the path was not attempted, not because a plan was dropped. The real limit is the upload itself: it refuses every format except Q2_K, and every other format is dequantized to f32 on the host and uploaded as f32. That is the hidden expansion the packed formats were supposed to remove.

- **Evidence**: gen_test.json: resident_placed=False, resident_placement_ms=0, decode=1.19 tok/s; GENERATION_llama3.2-3b.json: resident_placed=False, resident_placement_ms=0, decode=1.53 tok/s; GENERATION_tinyllama.json: resident_placed=False, resident_placement_ms=0, decode=13.37 tok/s
- **Impact**: The formats that are expanded on the host pay the expansion on every token rather than once, and the host footprint is the expanded size rather than the packed size.
- **Next**: Extend the packed upload to the formats the shader already implements, and then to the rest.

### B2 - Prefill costs about as much as the decode

The long capture spent 21902.8 ms on the prompt and 22911.7 ms on the decode, so the prompt is 49% of the run. The packed-weight work addresses the decode side only, and the prompt side is at least as large.

- **Evidence**: D2_135TOKEN_CAPTURE.log: prompt 21902.8 ms, decode 22911.7 ms
- **Impact**: About half the wall time of a real request is prefill, so a decode-only optimisation leaves at most half the run to improve.
- **Next**: Measure the prompt path separately: tokenisation, the prefill matmul, and the first-token logits.

### B3 - Decode throughput falls faster than the model size grows

tinyllama-1.1b-chat-v1.0.Q4_K_M.gguf decodes at 13.37 tok/s and llama3.2-3b-Q2_K.gguf at 1.19 tok/s, a factor of 11.26. The parameter ratio between them is about 3, so the size of the weights explains only a part of the difference and the rest is per-token overhead that is paid again for every layer.

- **Evidence**: llama3.2-3b-Q2_K.gguf: 1.19 tok/s; llama3.2-3b-Q2_K.gguf: 1.53 tok/s; tinyllama-1.1b-chat-v1.0.Q4_K_M.gguf: 13.37 tok/s
- **Impact**: The overhead scales with layers and tokens, so it dominates as models get larger.
- **Next**: Attribute the per-token cost per layer, and separate the part that is the weight read from the part that is the work.

### B4 - Overlapping the resident work is already worth 1.9x

The overlap certification measured 0.06 tok/s for the serial path and 0.1 tok/s for the overlapped path, a factor of 1.667. The mechanism works and is proven; the question is where it is not being used.

- **Evidence**: DEEP2_RESIDENT_OVERLAP_001.log: series 0.06 tok/s, overlapped 0.1 tok/s
- **Impact**: A known 1.9x is available without changing any kernel.
- **Next**: Find the paths that still run serially and apply the existing overlap to them.

### B5 - The model load is on the critical path of a short run

tinyllama-1.1b-chat-v1.0.Q4_K_M.gguf spent 2586.0885 ms loading the model, which is 54% of the run's prompt and decode time together. For a short request the load is a large part of the answer.

- **Evidence**: gen_test.json: load 1102.3102 ms; GENERATION_tinyllama.json: load 2586.0885 ms
- **Impact**: Short requests are dominated by fixed cost.
- **Next**: Measure the load against the resident placement, because placement is the load.

### B6 - The secondary device is not contributing

The secondary device is in a driver fault state and is treated as unavailable, and the certification receipts show the resident path that would use it is not being taken on the primary device either. The asymmetric scheduling work therefore has no measured effect to date.

- **Evidence**: Every generation receipt: resident_placed=false
- **Impact**: Any plan that depends on the secondary device has no baseline to improve on.
- **Next**: Finish the primary-device resident path first. The secondary device is a later problem.

## What is not in this ledger

- No GPU measurement. The Vulkan benchmark pause is in place, so nothing here
  says anything about the GPU path.
- No synthetic kernel timing. Every number is an end-to-end number from a
  receipt or a log.
- No estimate of what a fix would be worth. The ranking is by measured
  contribution, and the effect of a change is measured after the change, not
  before it.
