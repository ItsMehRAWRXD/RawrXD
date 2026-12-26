# Fabric / NU 3,200 GiB Implementation Gap Audit

**Audit basis:** static inspection of `codex/genesis-native-push` at commit `816fc5b7b086c2763a27bd624a05cc3eb85709a1`.
**Audit branch:** `codex/fabric-nu-implementation-audit-20261226`.
**Status:** findings only; no runtime execution, no certification, no promotion.

## 1. Scope and evidence boundary

The 3,200 GiB value is a logical address-space capacity. It is not evidence of 3,200 GiB of physical model tensors. The known model-data inventory is approximately 621 GB. This audit does not synthesize missing tensors or claim recovery of an absent NU implementation.

The repository snapshot contains Fabric source modules and NU3200 acceptance scripts. It does not contain a NU combiner implementation, a combiner executable, PDB/symbols, or a non-synthetic oracle trace. The only honest route is to implement a new, documented NU-compatible contract and label all newly selected semantics as design decisions until an external oracle exists.

## 2. High-confidence source findings

### P0 — Fabric paging data path is not correct yet

File: `src/fabric/fabric_paging.asm`

- `FabricPageTableInit` saves the incoming page count and cursor incorrectly. It stores RDX at `[rsp+40h]`, later reads that same location as the page count, and also reads `[rsp+48h]` as a cursor. The comments in the function acknowledge the confusion. Preserve both input arguments in distinct locals before calling `VirtualAlloc`.
- The explicit zeroing sequence uses `rep stosb` without establishing RDI as the table base and with RCX holding the returned pointer rather than the byte count. `VirtualAlloc` returns zero-filled committed memory, so remove the redundant sequence or set RDI/RCX correctly.
- `FabricPageAcquire` tests RDX for nonzero even though RDX is the shard slot. Slot zero is valid and must not be rejected.
- The bump cursor advances by R14 (the shard offset), not R15 (the requested length): `add rcx, r14`. This can allocate overlapping or nonsensical logical ranges.
- The function saves the pre-alignment cursor in RBX, stores the aligned value in the page record, but returns RBX. The returned address can therefore differ from the page record address.
- Before calling `FabricShardTableReadAt`, the function sets R8 to the destination address, then overwrites R8 with the bytes-read output pointer. The callee receives the output pointer as its destination buffer. Preserve the destination pointer and pass the fifth argument separately on the stack.
- On a failed read, the slot is reset to EMPTY but the bump cursor is not rolled back. This is safe only if cursor space is intentionally monotonic and never reused; document and test that policy.

### P0 — Lease path repeats the broken read argument setup

File: `src/fabric/fabric_residency.asm`

- `FabricLeaseAcquire` also places the destination address in R8 and then overwrites R8 with the bytes-read pointer before calling `FabricShardTableReadAt`.
- It advances the cursor using R14 (source shard offset) rather than R15 (requested byte length).
- It stores generation zero for newly loaded pages. That defeats stale-lease detection across reuse; generation must advance monotonically on each new page incarnation and must not be reset to zero.
- Its returned address and page-record address need to share the exact same aligned value.
- The page/lease implementation should have one canonical page-table layout and one owner for page state, cursor, and synchronization. Do not maintain parallel divergent state.

### P0 — GPU module is a host-memory placeholder, not a GPU backend

File: `src/fabric/fabric_gpu.asm`

- `GPU_HANDLE_ENTRY_SIZE EQU 32`, but declared field offsets extend through `GPUH_OFF_RESERVED EQU 28h` (40 bytes). The entry size and field layout are inconsistent.
- Slot address arithmetic multiplies the table base by the index before multiplying by entry size; it must calculate `base + index * entry_size`.
- The code checks RAX after loading the table pointer into RCX, so the null check tests a stale register.
- `FabricGpuAllocate` calls `VirtualAlloc`, writes a record at the returned allocation address rather than the selected handle-table slot, and returns the requested byte count instead of a stable handle.
- The selected backend is overwritten with `GPU_BACKEND_CPU`; AMD and NVIDIA IDs are accepted but no vendor/device allocation or transfer API is called.
- Upload/download use `_memcpy` for every backend. The AMD/NVIDIA branches are placeholders, not device transfers.
- `FabricGpuResidencyQuery` treats the opaque handle as an array index instead of resolving a handle-table entry.
- Transfer lengths are narrowed to DWORD without checking that the request fits the allocation and the API's supported length.
- Register preservation, stack alignment, handle validation, and per-handle locking need a full Windows x64 ABI audit.

Do not expose this module as GPU-capable until a real backend is wired and tested against device allocation, upload, download, bounds, and residency queries. A CPU staging backend must be named and reported as CPU.

### P0 — Shard table capacity is below the stated inventory

File: `src/fabric/fabric_shard_table.asm`

- `FABRIC_MAX_SHARDS EQU 64`, while the supplied inventory describes 359 valid GGUF containers. The current fixed table cannot open the full set simultaneously.
- Replace the fixed limit with a dynamically sized table or a verified larger limit, and test opening all 359 containers, duplicate opens, close/reopen, and partial failures.
- The existing `FabricShardTableReadAt` bytes-read ABI path must be validated with guard values and reads at offsets 0, interior offsets, exact EOF, and beyond EOF.

### P0 — SHA-256 provider setup has an invalid BCryptGetProperty call

File: `src/fabric/fabric_integrity.asm`

- The `BCryptGetProperty` setup overwrites the RDX pointer previously assigned to the output buffer with the numeric property identifier. The API expects a pointer to the UTF-16 property name in RDX, output buffer in R8, output buffer length in R9, and the result-size/flags stack arguments. The current call does not marshal those arguments correctly.
- Correct the Windows CNG ABI call, check every NTSTATUS, and test known SHA-256 vectors before treating page integrity as active.

### P1 — Tensor indexing does not yet calculate exact tensor payload lengths

Files: `acceptance/nu3200/combo_to_tensor_index.py`, `acceptance/nu3200/compute_tensor_spans.py`

- `combo_to_tensor_index.py` explicitly emits `"nbytes": null`; it does not calculate quantized tensor storage size.
- `compute_tensor_spans.py` infers each span from the next tensor offset. That span can include alignment padding and must not be represented as the tensor's exact payload length.
- Implement GGUF type/block-size-aware byte calculation, validate dimensions and multiplication overflow, validate alignment and shard bounds, and compare exact tensor payload ends against the next tensor offset and file size.
- The tensor index must include the GGUF container identity, file size/hash, metadata version, tensor name, dimensions, GGML type, absolute file offset, exact payload byte length, and validation status.

## 3. Build integration discrepancy in this repository snapshot

The root `CMakeLists.txt` references:

- `src/fabric/fabric_core.asm`
- `src/fabric/fabric_manifest.asm`
- `src/fabric/fabric_shard_table.asm`
- `src/fabric/fabric_paging.asm`
- `src/fabric/fabric_residency.asm`
- `src/fabric/fabric_integrity.asm`
- `src/fabric/fabric_gpu.asm`

In the audited Git tree, only the last five files are present under `src/fabric`; `fabric_core.asm` and `fabric_manifest.asm` are absent. Reconcile this snapshot with the active Windows worktree before attempting a build. Do not infer that local-only files are absent from the user's machine.

## 4. Existing tests do not establish 3,200 GiB backing

File: `tests/fabric_core_test.cpp`

The test creates a small temporary text file, checks a capacity constant and range validation, then performs small reads. It does not establish:

- backing or mapping of a 3,200 GiB logical range;
- full inventory coverage of 359 GGUF containers;
- exact tensor payload accounting;
- reads crossing shard boundaries;
- page allocation/read/release/eviction correctness;
- persistence or crash recovery;
- GPU residency or transfers;
- concurrent readers/writers or lease-generation safety.

Add tests with real GGUF shards for end-to-end evidence. Synthetic fixtures remain useful for unit tests but must be clearly labelled and cannot satisfy real-model acceptance.

## 5. New NU contract required (not recovered original behavior)

Implement a new versioned contract, e.g. `NU_COMBINER_CONTRACT_V1`, with explicit types and deterministic error behavior:

1. **Inventory:** register immutable shard identities (canonical path, size, SHA-256, GGUF version).
2. **Tensor catalog:** register exact tensor metadata and payload extents; reject duplicates, overlaps, malformed dimensions, unsupported quant types, and out-of-bounds extents.
3. **Resolver:** map tensor name / tensor ID to one exact shard and byte interval.
4. **Read planner:** split a logical request into deterministic shard/page segments; return an explicit unmapped-range error for absent data.
5. **Router:** choose an available execution backend using documented deterministic rules; return the selected backend and reason.
6. **Dispatcher:** submit only validated buffers and lengths; preserve request identity and completion status.
7. **Combiner:** aggregate results in a defined order with explicit partial-failure semantics. Do not invent tie-breaks and call them recovered NU behavior.
8. **Receipt:** record contract version, source hashes, selected routes, byte ranges, result hashes, errors, and process exit status.

Keep all unresolved original NU semantics in an `UNKNOWN_ORACLE_BEHAVIOR` section. A future binary, PDB, trace, or golden output can replace those unknowns with evidence-backed behavior.

## 6. Required acceptance gates

| Gate | Required proof |
|---|---|
| Inventory completeness | All 359 real containers enumerated; exact file sizes and SHA-256 recorded |
| Tensor accounting | Exact per-tensor byte lengths; no overlaps; no out-of-file extents; exact totals reconcile |
| Logical addressing | Checked 64-bit range mapping; unmapped ranges fail explicitly |
| Shard reads | Byte-for-byte comparison against source files, including boundary and cross-shard requests |
| Paging | Correct address, length, state transitions, pin counts, eviction, and reload |
| Residency | Monotonic generation, stale-lease rejection, concurrent stress |
| Integrity | Known SHA-256 vectors and corrupted-page rejection |
| GPU | Actual AMD device allocation/copy/readback, or truthful CPU-only status |
| Recovery | Restart and crash-injection tests with durable receipts |
| NU equivalence | Requires an external oracle; otherwise mark as new implementation, not reverse-engineered equivalence |

## 7. Release policy

Keep `PROMOTE=0`, `CERTIFIED=0`, and `RELEASE=HELD` until all required evidence gates pass. Passing a capacity constant test is not proof of physical backing. Passing synthetic unit tests is not proof of real GGUF integration. A newly authored NU contract is not proof of equivalence to a nonexistent original implementation.

## 8. Immediate execution order

1. Reconcile the audited Git snapshot with the actual Windows worktree and preserve all existing changes.
2. Fix paging and lease argument preservation, cursor arithmetic, alignment, and generation handling.
3. Fix shard-table capacity and verify the `bytes_read` ABI with guard values.
4. Fix the CNG property call and verify SHA-256 known vectors.
5. Replace the GPU placeholder with a truthful CPU backend plus a separately implemented real AMD backend.
6. Replace inferred tensor spans with exact GGUF quantization-aware lengths.
7. Implement `NU_COMBINER_CONTRACT_V1` and a deterministic conformance harness.
8. Run real-shard integration and recovery tests; publish receipts and keep promotion held until independently verified.

**Audit conclusion:** There is real Fabric source to repair and extend. The current snapshot does not establish a working 3,200 GiB backing path or a recovered NU combiner. The productive next step is implementation and conformance testing against the real 621 GB tensor inventory, while preserving the distinction between actual data, logical capacity, and newly designed NU behavior.
