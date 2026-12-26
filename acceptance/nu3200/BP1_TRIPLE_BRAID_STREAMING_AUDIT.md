# BP1 Triple-Braid Streaming Contract (Engineering Draft)

Status: DESIGN / NOT IMPLEMENTED / NOT CERTIFIED

This document records the source audit and the proposed runtime contract. It is not evidence that a 671B model has been quantized, loaded, or run.

## 1. What exists in the repository

Observed on `main` at commit `05bd0c54ebd0affc7473fd0b1996c599ea5cf918`:

- `~dev/rawrxd/src/rawr_braid_classifier.hpp` defines `WF_B1` as binary sign weights and advertises 34 bytes per 256-weight block (32-byte sign bitmap + 2-byte scale).
- Its classifier selects B1 only when the nonzero density is below 20%; it does not force all tensors into B1.
- `~dev/rawrxd/src/rawr_braid_integration.hpp` defines a four-slot transient ring and role-based minimum precision: Q/K 4 bits, V/O 3 bits, FFN 2 bits, norm/output 6 bits. These policies promote many blocks above B1.
- `~dev/rawrxd/src/deep2/BP16Streamer.hpp` is an empty stub.
- `~dev/rawrxd/src/core/gold_link_closure.cpp` contains a BP16Streamer stub whose `open()` returns false, whose tensor count/file size are zero, and whose lookup/mapping methods fail.
- `Deep2Engine.h` declares `loadModelFromBP16()`, a `bp16Streamer_` member, and `bp16Enabled_`; repository search found no working BP16Streamer method implementation or call path connecting it to inference.

These findings mean the existing declarations are not a functioning BP16 or BP1 streaming implementation.

## 2. Compression arithmetic

The current B1 block representation is 256 sign bits + one 16-bit scale = 34 bytes for 256 weights.

- FP32 source: 1,024 bytes per 256 weights. B1 payload is 3.3203125% of FP32, or 96.6796875% smaller before indexes/alignment.
- FP16 source: 512 bytes per 256 weights. B1 payload is 6.640625% of FP16, or 93.359375% smaller before indexes/alignment.
- The often-quoted 98% reduction is not supported by this representation.

For 671,000,000,000 weights, ignoring tensor metadata and padding:
- FP16: 1,342,000,000,000 bytes.
- B1 signs only: 83,875,000,000 bytes.
- One 16-bit scale per 256 weights: 5,242,187,500 bytes.
- B1 plus scales: 89,117,187,500 bytes (~83.0 GiB).

This is a storage estimate, not a quality or successful-inference claim.

## 3. Triple-braid ambiguity — must be resolved in the format header

"Triple braided BP1" can describe materially different encodings. Never infer one from the name.

A. **Three-way partition, one total bit per original weight**: each weight belongs to exactly one of three disjoint streams. Aggregate sign payload remains N/8 bytes; the streams are independently addressable. This is a distribution/layout strategy, not three bits of information per weight.

B. **Three independent bit planes per original weight**: each weight has three sign/residual decisions. Aggregate payload is at least 3N/8 bytes plus scales/metadata. This is a 3-bit representation, not BP1 in aggregate.

C. **Three redundant copies of the same sign plane**: aggregate payload is 3N/8 bytes with no additional model information and is usually wasteful except for a separately justified resilience purpose.

A manifest must identify the selected mode and each braid's exact logical coverage. Until then, do not claim a byte count, compression ratio, or decode semantics for "triple braid".

## 4. Required load and inference lifecycle

1. **Select/open**: open original GGUF shards read-only; capture size, SHA-256, model metadata, tensor names/shapes/types, data-section offsets, and shard identities.
2. **Index**: validate every tensor extent and quantization block layout. Produce a deterministic tensor/block index. Unknown GGML types or malformed offsets fail closed.
3. **Prepare BP1**: if no compatible BP1 sidecar exists, stream source tensor blocks and create a separate sidecar using temp-file + flush + atomic rename. Never modify source GGUF. Record source hashes and quantizer version in the sidecar manifest.
4. **Validate sidecar**: verify manifest version, tensor identity, block counts, offsets, lengths, checksums, braid mode, scale encoding, and decoder version before making it selectable.
5. **Inference request**: request a bounded block range by tensor ID and block index. Do not load or materialize the entire model.
6. **Read**: perform positional reads into a bounded compressed-page cache. Reads must be cancellable and short-read aware.
7. **Execute**: prefer a fused sign-weight GEMV/GEMM kernel that consumes packed bits and scales directly. If a backend cannot consume BP1, decode only the current tile into a bounded scratch buffer; never expand the full tensor/model.
8. **Release**: return scratch pages to the pool after the consuming GPU fence/CPU operation completes. Cache only under an explicit bounded LRU policy.
9. **Unload/switch**: cancel outstanding reads, wait for consumers/fences, invalidate leases, release mapped pages, then close source and sidecar handles.

## 5. Required manifest fields

At minimum:

- `format`, `format_version`, `quantizer_build_id`, `decoder_build_id`
- `source_model_id`, `source_shards[]` with canonical identity, size, SHA-256
- `tensor_id`, `tensor_name`, `shape[]`, `source_ggml_type`, `source_file_id`, `source_offset`, `source_nbytes`
- `block_elements`, `block_count`, `scale_encoding`, `scale_bytes_per_block`
- `braid_mode`, `braid_streams[]` with file/range/coverage/checksum
- `logical_offset`, `compressed_nbytes`, `block_index_offset`
- `source_to_sidecar_provenance` and per-block checksum or authenticated digest

All integer ranges must be checked for overflow. A block may not silently cross a source shard boundary.

## 6. Quality and correctness gates

A successful pack/unpack round-trip proves only codec consistency, not model quality.

Required tests before model acceptance:
- Exhaustive sign-bit ordering tests, including tails and unaligned offsets.
- Scale serialization, NaN/Inf, all-zero, subnormal, and extreme-value tests.
- Three-braid coverage tests proving no missing or duplicated weight indices.
- Randomized encode/decode and byte-for-byte deterministic output tests.
- Short reads, cancellation, concurrent reads, cache eviction, model switch, and stale-lease tests.
- Compare dequantized tensors against source using max/mean error, cosine similarity, and per-layer statistics.
- Run full model evaluation: perplexity on held-out text, task benchmarks, long-context, and generation coherence. Compare baseline and each braid policy.
- Record tokens/sec, first-token latency, I/O bytes, page faults, peak RAM/VRAM, cache hit rate, and decode time.

BP1 should be treated as an experimental representation until the real model passes these gates. The current role-based precision policy conflicts with a forced-all-BP1 request and must become an explicit user-selected policy, not an undocumented classifier side effect.

## 7. Native integration work still required

- Replace the empty BP16Streamer declaration/stub with a real read-only indexed stream implementation.
- Remove the duplicate stub class from `gold_link_closure.cpp` once a real implementation is linked.
- Connect model selection to source validation, sidecar discovery/build, and stream initialization.
- Connect tensor/block reads to Fabric page acquisition and lease release.
- Add a packed-B1 CPU kernel and/or backend-specific GPU kernel; do not silently route BP1 through a fake Q4/Q8 path.
- Make the transient ring consume the stream interface with backpressure, cancellation, and bounded memory.
- Add native tests for real GGUF files and a small model end-to-end before attempting 671B.

## 8. Relationship to the 3,200 GiB Fabric address space

The 3,200 GiB number remains a logical capacity ceiling. The BP1 manifest maps only verified sidecar/source bytes. Unmapped logical addresses remain unmapped and must fail reads. Streaming and compression can reduce the resident working set; they do not create missing model parameters or physical backing.

Release/certification remains HELD until native implementation and real-model evidence exist.
