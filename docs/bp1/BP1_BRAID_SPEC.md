# RawrXD BP1 Triple-Braid Streaming Codec Specification (`.bp1b` v1)

Status: Authoritative Reference Specification (`PROMOTE=0`, `CERTIFIED=0`, `RELEASE=HELD`, `MODEL_RETIREMENT=PROHIBITED`)
Implementation target: Native x64 MASM (`ml64 /W3 /WX`, `/NODEFAULTLIB`, `kernel32.lib` + `bcrypt.lib` only) on RawrXD Fabric.

> **Source-of-truth invariant**: BP1 is a lossy derived representation. Source GGUF shards remain authoritative and are never modified or deleted.

## 1. BP1 Group Encoding

- **Group size** [**RECOVERED**, `BraidedQuantizer.hpp:120`]: `BP1_GROUP_SIZE = 32` elements.
- **Scale** [**RECOVERED**, `BraidedQuantizer.hpp:386-393`]: One IEEE 754 `f32` per 32-element group, `scale = max_{i=0..count-1} |v_i|` (`amax`).
- **Offset** [**SPECIFIED** from `BraidedQuantizer.hpp:394`]: Omitted from wire format because `offset = 0.0f` for all `bits <= 4`.
- **Bit order** [**RECOVERED**, `BraidedQuantizer.hpp:136-144`]: LSB-first within each byte, 4 bytes per 32-element group:
  - Element `k` (`0 <= k < count <= 32`) maps to byte `k >> 3`, bit `k & 7`.
  - Bit = `1` if `v_k >= 0.0f`, else `0`. Unused tail bits (`k >= count`) are `0`.
- **Wire layout per BP1 group** [**SPECIFIED**]: 8 bytes total = `[0..3] f32 scale` + `[4..7] u8 sign_bits[4]` = **2.000 bits/weight** before container index/hashes.
- **Decode** [**RECOVERED**, `BraidedQuantizer.hpp:146-153`]: For `0 <= k < count`, `dst[k] = ((sign_bits[k >> 3] >> (k & 7)) & 1) ? +scale : -scale`.
- **Zero handling** [**RECOVERED**, `BraidedQuantizer.hpp:140,150`]: `+0.0f` and `-0.0f` satisfy `>= 0.0f` -> bit `1` -> decode to `+scale` (exact `+0.0f` iff all elements in the group are zero).
- **Non-finite handling** [**SPECIFIED**; `MISSING` in recovered source]:
  - Before computing `amax` and sign bit, inspect raw IEEE 754 bits `u = bits(v)`:
  - If `(u & 0x7F800000) == 0x7F800000`: increment `nonfinite_count`:
    - If `(u & 0x007FFFFF) != 0` (NaN): sanitize to `+0.0f` (bit `1`, contributes `0.0f` to `amax`).
    - Else if `(u & 0x80000000) == 0` (+Inf): sanitize to `+FLT_MAX` (`0x7F7FFFFF`).
    - Else (-Inf): sanitize to `-FLT_MAX` (`0xFF7FFFFF`).
  - Guarantees `scale` is always finite and `>= 0.0f`.

## 2. Triple-Braid Partitioning Layout

- **Mode** [**RECOVERED**, `BraidedQuantizer.hpp:344-358,418-458`]: **Column-partitioned** disjoint strips (`n_braids = 3`).
- Given a tensor with `numel` elements and inner dimension `cols = dims[0]`, `rows = numel / cols`:
  - `cols_per_braid = (cols + 2) / 3`
  - Braid `b in {0, 1, 2}` owns columns `[b * cols_per_braid, min((b+1) * cols_per_braid, cols))` across all `rows`.
  - If `b * cols_per_braid >= cols`, `braid_cols = 0` (empty braid).
  - Within braid `b`, element `(r, c_local)` (`0 <= r < rows`, `0 <= c_local < braid_cols`) has linear index `idx = r * braid_cols + c_local` and maps to source column `col = b * cols_per_braid + c_local`.
- **Partition invariant** [**RECOVERED**]: Every source element `(r, col)` belongs to **exact count = 1** braid (`b = col / cols_per_braid`). Total encoded elements across all 3 braids equal `rows * cols` (`1x`, not `3x`).

## 3. Container Format (`.bp1b` v1) [**SPECIFIED**]

All integers are little-endian.

### 3.1 File Header (128 bytes, offset 0)
| Offset | Size | Field | Value / Description |
| ---: | ---: | --- | --- |
| 0 | 8 | `magic` | `"BP1BRAID"` (`4449415242315042h`) |
| 8 | 4 | `version` | `1` |
| 12 | 4 | `flags` | `0` |
| 16 | 4 | `n_braids` | `3` |
| 20 | 4 | `group_size` | `32` |
| 24 | 4 | `groups_per_block` | `128` (4,096 elements max per random-access container block) |
| 28 | 4 | `tensor_count` | Number of tensors in container |
| 32 | 8 | `tensor_index_offset` | Byte offset of Tensor Index array (= 128) |
| 40 | 8 | `block_dir_offset` | Byte offset of Block Directory array |
| 48 | 8 | `payload_offset` | Byte offset of encoded BP1 payload |
| 56 | 8 | `total_blocks` | Total container blocks across all tensors & braids |
| 64 | 64 | `reserved` | Zero-filled |

### 3.2 Per-Tensor Index Entry (176 bytes each)
| Offset | Size | Field | Description |
| ---: | ---: | --- | --- |
| 0 | 64 | `name` | UTF-8 NUL-padded tensor name |
| 64 | 8 | `rows` | Outer element count (`numel / cols`) |
| 72 | 8 | `cols` | Inner dimension (`dims[0]`) |
| 80 | 8 | `numel` | `rows * cols` |
| 88 | 4 | `source_ggml_type` | Source GGML type ID (`0=F32, 1=F16, 12=Q4_K, 30=BF16`) |
| 92 | 4 | `n_braids` | `3` |
| 96 | 8 | `source_bytes` | Exact byte length of source tensor in GGUF |
| 104 | 32 | `source_sha256` | SHA-256 of raw source tensor bytes (provenance) |
| 136 | 12 | `braid_first_block[3]` | Starting global block index for each braid `0..2` |
| 148 | 12 | `braid_block_count[3]` | Number of container blocks in each braid `0..2` |
| 160 | 12 | `braid_cols[3]` | Column width of each braid `0..2` |
| 172 | 4 | `nonfinite_sanitized` | Count of NaN/Inf inputs sanitized during encoding |

### 3.3 Per-Block Directory Entry (48 bytes each)
| Offset | Size | Field | Description |
| ---: | ---: | --- | --- |
| 0 | 8 | `payload_rel_offset` | Byte offset relative to `payload_offset` |
| 8 | 4 | `encoded_bytes` | Exact encoded byte length (`n_groups * 8`, max 1,024) |
| 12 | 4 | `elem_count` | Exact element count in this block (max 4,096) |
| 16 | 32 | `sha256` | SHA-256 of the `encoded_bytes` payload of this block |

### 3.4 Random Access & Streaming Contract [**SPECIFIED**]
1. Container file is opened through RawrXD Fabric (`FabricShardTableOpen`) and mapped into the 3,200 GiB logical address space (`FabricMapExtent`).
2. To decode any individual container block `blk_idx` (random access):
   - Read its 48-byte directory entry via Fabric lease (`FabricLeaseAcquire` -> copy -> `FabricLeaseRelease` + `FabricPageEvict`).
   - Read its `encoded_bytes` (`<= 1,024 B`) payload via Fabric lease (`FabricLeaseAcquire` -> copy -> `FabricLeaseRelease` + `FabricPageEvict`).
   - Compute SHA-256 of the encoded payload via `FabricComputeSHA256` and fail-closed (`BP1_STATUS_ERR_CORRUPT`) if it does not match `block_dir[blk_idx].sha256`.
   - Decode the `<= 128` BP1 groups directly into the caller-supplied bounded F32 tile buffer (e.g., 1 MiB = 262,144 floats = 64 blocks).
   - Return `elem_count` to caller; caller consumes the tile and reuses the same buffer for the next block. No full-tensor FP16/FP32 buffer is ever allocated.
