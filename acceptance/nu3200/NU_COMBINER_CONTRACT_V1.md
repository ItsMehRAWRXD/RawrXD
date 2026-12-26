# NU Combiner Contract V1

This is a new, deterministic implementation contract. It is not a reverse-engineered copy of an unavailable NU binary. It does not invent tensor data or fill unmapped logical addresses.

## What it does

- Hashes every input shard with SHA-256 and records its actual file size.
- Computes tensor payload lengths from an explicit GGML block-size table.
- Rejects unsupported quantization types instead of guessing.
- Checks physical tensor extents against file size and rejects overlaps.
- Assigns each verified tensor a stable logical offset using shard order, file offset, tensor name, and 64-byte alignment.
- Reads logical ranges from the original shard files byte-for-byte.
- Rejects any read that touches an unmapped logical address.

The 3,200 GiB capacity is the logical ceiling. Only actual indexed tensor payloads are mapped.

## Input report

Provide a JSON file with a `shards` array. Each shard needs an existing `path` and a `tensors` array. Each tensor needs `name`, `qtype`, `dims`, and `offset`.

Offsets default to absolute file offsets. If the source report stores GGUF tensor offsets relative to the start of the GGUF data section, set `offset_basis` to `gguf_data_relative` and provide the actual `data_offset`. Do not label relative offsets as absolute. The adapter must obtain the data-section offset by parsing that GGUF container.

## Run

From the repository root:

    python acceptance/nu3200/nu_combiner_v1.py --combo path/to/combo-report.json --index out/tensor_index_v1.jsonl --summary out/nu_combiner_v1_summary.json

The tool streams shard hashing and writes deterministic JSONL plus a summary. The full-file SHA-256 pass reads every input shard, so plan for disk I/O proportional to the total shard bytes.

## Tests

Run the synthetic contract tests:

    python acceptance/nu3200/test_nu_combiner_v1.py

These tests verify byte sizing, overlap rejection, unmapped-range rejection, and byte-exact reads against small fixtures. They are unit tests only; they do not certify the real model inventory or Fabric runtime.

## Known limits

- The combo report must already contain correct GGUF tensor metadata and the correct offset basis. This script is not a complete GGUF binary parser.
- Unsupported GGML types fail closed. Extend the type table only from authoritative GGML definitions and add test vectors.
- The logical packing order and 64-byte alignment are newly specified behavior, not recovered NU routing/tie-break semantics.
- This Python reference implementation is not a replacement for the native MASM/C++ Fabric data path.
- No claim of 3,200 GiB of physical parameters is made. Unpopulated ranges remain unmapped.
