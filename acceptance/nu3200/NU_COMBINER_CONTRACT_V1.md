# NU Combiner Contract V1

**Status:** Implemented in native `ml64` x64 MASM (`src/nu/`), zero CRT (`/NODEFAULTLIB`), zero third-party deps (`kernel32.lib` + `bcrypt.lib` only).
**Provenance Boundary:** This contract is **NEW-DEFINED** over **RECOVERED** Fabric APIs. It is **not** claimed to be reverse-engineered equivalence to an unrecovered NU combiner binary.
**Hold Flags:** `PROMOTE=0`, `CERTIFIED=0`, `NU_CERTIFIED=0`, `RELEASE=HELD`, `COMBINER_SEMANTICS=ORACLE_REQUIRED`.

---

## 1. Provenance Tagging of Every Contract Element

| Element | Tag | Details |
|---|---|---|
| Logical address space `3,200 GiB = 3,435,973,836,800 B = 032000000000h` | `RECOVERED` | `src/fabric/fabric_constants.inc` (`FABRIC_CAPACITY_BYTES`) |
| Fabric status codes `0..11` (`OK`, `ERR_INVALID`, `OOM`, `IO`, `UNMAPPED`, `NOT_IMPLEMENTED`, `BUSY`, `STALE_GEN`, `PINNED`, `CORRUPT`, `OVERLAP`, `TABLE_FULL`) | `RECOVERED` | `src/fabric/fabric_constants.inc` |
| Fabric 64B/128B descriptor layouts (`SHARD_RECORD`, `PAGE_ENTRY`, `SPACE_EXTENT`, `TENSOR_RECORD`, `SHARD_SCAN_STATS`) | `RECOVERED` | `src/fabric/fabric_layout.inc` |
| Convergence & Greed inventory ABI (`GI_INVENTORY`, `GI_MODEL_ENTRY`, `gi_parse_shard_index`, `gi_validate_shard_group`, `gi_group_duplicates`, `gi_group_shards`) | `RECOVERED` | `src/asm/convergence/greed_inventory.inc` (4 stubs repaired in place) |
| Kimi K2 Q4_K_M backing: 13 shards, 1,096 tensors, 621,245,224,864 B physical, 621,238,241,280 B encoded, 1,026,408,232,448 params, 0 cross-shard tensors | `MODEL-DERIVED` | `F:\OllamaModels\Kimi-K2-Instruct-0905-GGUF\Q4_K_M` (read-only) |
| DeepSeek-R1 Q4_K_M second-model backing: 11 shards, 1,025 tensors, 404,430,188,064 B physical, 404,424,884,224 B encoded | `MODEL-DERIVED` | `F:\OllamaModels\DeepSeek-R1-Q4_K_M-COMPLETE` (read-only) |
| GGUF v2/v3 binary header, alignment, and GGML quantization row-geometry byte sizing | `REFERENCE-DERIVED` | GGUF / GGML specification implemented in `src/fabric/fabric_tensor_index.asm` |
| Windows x64 ABI (`PROC FRAME`, 16B stack alignment, 32B shadow space) & CNG SHA-256 (`bcrypt.dll`) | `REFERENCE-DERIVED` | Microsoft x64 ABI & Win32 CNG |
| `NU_COMBINER_CONTRACT_VERSION = 1` and 64B/128B structs (`NU_RESOLVE_RESULT`, `NU_ROUTE_DECISION`, `NU_DISPATCH_REQ`, `NU_DISPATCH_COMPLETION`, `NU_AGGREGATE_CTX`, `NU_AGGREGATE_RECEIPT`) | `NEW-DEFINED` | `src/nu/nu_combiner_contract.inc` |
| Resolver API (`NuCombinerInit`, `NuCombinerShutdown`, `NuCombinerRegisterShardW`, `NuCombinerResolveTensorByName`, `NuCombinerResolveLogical`) | `NEW-DEFINED` | `src/nu/nu_combiner_resolver.asm` |
| Deterministic Router API (`NuCombinerRoute`, `NU_BACKEND_*`, `NU_REASON_*`, `NU_ROUTE_FLAG_STRICT_GPU`) | `NEW-DEFINED` | `src/nu/nu_combiner_router.asm` |
| Dispatcher API (`NuCombinerDispatch` over `FabricTensorReadLogical` + `FabricComputeSHA256`) | `NEW-DEFINED` | `src/nu/nu_combiner_dispatch.asm` |
| Ordered Aggregator API (`NuCombinerAggregateBegin`, `NuCombinerAggregateAdd`, `NuCombinerAggregateFinish`) with fail-closed partial-failure & streaming SHA-256 | `NEW-DEFINED` | `src/nu/nu_combiner_aggregate.asm` |
| Original NU combiner multi-model blending / tie-breaking / proprietary routing heuristics / undocumented opcodes | `ORACLE_REQUIRED` | Held under `COMBINER_SEMANTICS=ORACLE_REQUIRED` until an external binary, PDB, or non-synthetic oracle trace is supplied |

---

## 2. Unbacked Range Policy (Strict Fail-Closed)

- The 3,200 GiB logical address space (`[0, 032000000000h)`) is sparse.
- Only registered, GGUF-validated shard extents are mapped via `FabricMapExtent`.
- Any read, route, or resolve touching an unbacked logical offset inside `[0, 3,200 GiB)` **must** return `FABRIC_STATUS_ERR_UNMAPPED (4)` with `bytes_read = 0`.
- Any offset or range `>= 3,200 GiB` (or 64-bit overflow) **must** return `FABRIC_STATUS_ERR_INVALID (1)`.
- Missing parameter bytes are **never** fabricated, zero-filled, or synthesized.

---

## 3. Module Summary (`src/nu/`)

1. **`nu_combiner_resolver.asm`** — Initializes/shuts down Fabric subsystems, opens and scans real GGUF shards, maps each shard extent into logical space (rejecting overlaps), and resolves tensor names or logical ranges fail-closed.
2. **`nu_combiner_router.asm`** — Validates bounds and mapping via `FabricResolveLogical`, computes chunk count (`ceil(length / 65536)`), and deterministically selects `NU_BACKEND_CPU_FABRIC`. When `NU_BACKEND_GPU_VULKAN` is requested while Fabric GPU is `GPU_BACKEND_CPU_DISABLED`, either falls back with `NU_REASON_GPU_FALLBACK_CPU` or fails closed with `FABRIC_STATUS_ERR_NOT_IMPLEMENTED (5)` if `NU_ROUTE_FLAG_STRICT_GPU` is set.
3. **`nu_combiner_dispatch.asm`** — Validates request and optional route, reads through `FabricTensorReadLogical`, checks exact `bytes_read == length`, hashes payload via `FabricComputeSHA256`, and echoes `req_id` and `status`.
4. **`nu_combiner_aggregate.asm`** — Streams succeeded payloads in caller order into CNG SHA-256 (`FabricSha256Begin/Update/Finish`). Failed completions increment `fail_reqs`, record `first_error`, and never pollute the digest. `NuCombinerAggregateFinish` returns `FABRIC_STATUS_OK` **only** if `fail_reqs == 0 && ok_reqs > 0`.

---

## 4. UNKNOWN_ORACLE_BEHAVIOR

The following remain `ORACLE_REQUIRED` and are intentionally **not** guessed or claimed as recovered:
- Original NU combiner tensor fusion / weighted aggregation math across heterogeneous models.
- Original NU tie-breaking when duplicate tensor names exist across independent model families.
- Original NU dynamic GPU/CPU cost-model thresholds and NU-specific wire/opcode formats.
