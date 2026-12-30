# Fabric baseline

The Fabric implementation for this repository is the MASM `rawrxd_fabric`
library built by the root `CMakeLists.txt` from `src/fabric/*.asm`.

- `fabric_residency.asm` owns `FabricSpace`: shard placement in the 3,200 GiB
  logical space and budgeted leases (`FabricSpaceAcquire`, `FabricSpaceRelease`,
  `FabricSpaceRead`).
- `src/deep2/Deep2FabricBridge.cpp` connects Deep2 to that space. Enabling it
  calls `FabricSpaceForbidResolve`, so no whole-shard view can be created while
  Deep2 uses Fabric. `FabricSpaceResolve` is called only by tests and the
  NU-3200 layout tool.
- `src/deep2/Deep2FabricRuntime.cpp` runs deepseek2 models (DeepSeek R1, Kimi K2)
  on the `src/fabric_infer` runtime, which reads every weight through leases.
- `tests/fabric_boundary_test.cpp` checks reads across granule and shard
  boundaries, eviction, trim and repeated enable/disable cycles.

## MASM inference coverage

- `fabric_quant.asm`: weight decoders, row dot and axpy kernels, RMSNorm.
  `tests/fabric_quant_test.cpp` checks them bit for bit against
  `src/fabric_infer/QuantKernels.cpp`.
- `fabric_ops.asm`: RoPE, the attention head, SwiGLU, sigmoid, expert routing,
  residual addition and the finiteness check. `tests/fabric_ops_test.cpp`
  compares them with C++ references and checks that nonvolatile registers are
  preserved. `fabric_infer_cli run ... reference` selects the C++ versions.
- `fabric_model.asm`: GGUF shard discovery, header parsing, metadata and the
  tensor index. `fabric_tokenizer.asm`: the deepseek-v3 and kimi-k2 BPE
  tokenizers. `tests/fabric_model_test.cpp` compares both with
  `GgufModel.cpp` and `Tokenizer.cpp`, and `reference` selects those too.
- `fabric_runtime.asm`: deepseek2 configuration, validation, layer binding and
  YaRN setup. `tests/fabric_runtime_test.cpp` compares it with
  `DeepseekRuntime::load`.
- `fabric_pool.asm`: the worker pool. A run returns only after its chunks
  finish, stops scheduling on failure or cancellation and rejects reentrant
  use. `tests/fabric_pool_test.cpp` tests it in isolation.
- `fabric_forward.asm`: the layer loop and lease ownership on top of that
  setup, using `fabric_pool.asm`. Each weight window is acquired, used and released in a
  fixed order, and every exit path leaves no lease held.
  `tests/fabric_runtime_test.cpp` compares its per-layer outputs, logits and
  lease counts bit for bit with `DeepseekRuntime::forward`.
- `DeepseekRuntime` loads and runs through the MASM runtime by default, so
  `fabric_infer_cli`, Deep2 and the IDE use it. `RuntimeOptions::cppLoop` or
  `referenceOps` selects the C++ loop for comparison. The runtime copies the
  MASM loader's results into its C++ containers.

## GPU

Fabric inference is CPU-only. `fabric_gpu.asm` implements only the host-memory
backend and refuses device backend ids, so no VRAM is allocated or reported by
Fabric. Dual-GPU Fabric execution is not implemented.

## Combiner

`src/nu/nu_combiner_*.asm` builds `rawrxd_combiner` on top of `FabricSpace`.
Its scope is model-byte resolution, routing, reading and verification. It does
not combine model outputs or define multi-model inference.

- Resolver: parses GGUF headers and maps a tensor to shard, file offset,
  length and Fabric address.
- Router: checks that a range is mapped and in bounds and selects a backend.
- Dispatcher: reads in 64 KiB chunks and produces a SHA-256 digest.
- Aggregator: counts successes and failures in call order, totals bytes and
  hashes the concatenated succeeded payloads.

`tools/nu3200/nu_combiner_semantics_oracle.py` recomputes the trace from
`nu_combiner_run` directly from the shards. The receipt records
`combiner_semantics=LAYOUT_VERIFIED`.

The oracle verifies the combiner contract. It does not read the full model
set. Every tensor is resolved and routed, but the evidence run reads only up
to the first 128 KiB of each tensor. The receipt states this with
`combiner_read_coverage=SAMPLED` and reports `combiner_verified_bytes` next to
`combiner_tensor_bytes`.

## Alternate branches

- `fabric/nu3200-masm-20261226`: a separate Fabric implementation. Not ported;
  this baseline already provides budgeted residency.
- `nu/combiner-masm-20261226`: its combiner contract is ported to `src/nu`.
- `bp1/braid-stream-masm-20261226`: a lossy 2-bit codec with relative L2 error
  of about 1.7 to 1.9 on Kimi K2 tensors. Rejected for the full-weight path.
