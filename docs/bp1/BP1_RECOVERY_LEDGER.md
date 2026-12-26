# RawrXD BP1 & Triple-Braid Recovery Ledger

Generated: 2026-12-26 (America/New_York)
Repository: `ItsMehRAWRXD/RawrXD` (`F:\rawrxd`)
Working Branch: `bp1/braid-stream-masm-20261226` (off `origin/fabric/nu3200-masm-20261226` @ `760487be43`)

## Verdict on `BraidedQuantizer.hpp`

**`BraidedQuantizer.hpp` DOES EXIST in Git history**, though it is absent from the current working tree `F:\rawrxd\src` and `include`.

It was preserved on branch `origin/recovery/sovereign-braided-streamer-20261114` (HEAD `288db21cd0af1148462e9e56e322c51bfa22b547`, originally copied from `ItsMehRAWRXD/RawrXD-IDE-Final` @ `b57a9880825e81dd44c218da23f920629afeafc3`), and also appears in flattened historical snapshots (`12827a26e6`, `582fdbe36c`).

Two **distinct** `BraidedQuantizer.hpp` implementations exist in that recovery branch:
1. `recovered/sovereign-braided-2026/src/BraidedQuantizer.hpp` (commit `6b5813a740`, 1,255 lines) — the multi-precision `BP1`..`BPF32` quantizer, `BraidManager`, `BRAID_MAX`..`BRAID_RETAIN` profiles, `pack_1bit`/`unpack_1bit`, and `matvec_braided` referenced in the user's pasted notes.
2. `recovered/sovereign-braided-2026/src/quantization/BraidedQuantizer.{hpp,cpp}` (commits `f2a792d7c8` / `a772801491`) — an unrelated 8-bit 2+2+4 cumulative bit-plane quantizer (no BP1).

## File Inventory & Provenance

| Path | Location / Commit | Bytes | SHA-256 | What It Defines |
| --- | --- | ---: | --- | --- |
| `recovered/sovereign-braided-2026/src/BraidedQuantizer.hpp` | `origin/recovery/sovereign-braided-streamer-20261114` (`6b5813a740` / `288db21cd0`) | 55,374 | `cb964c7d35e038b82e3f00819e26af6e82a1bde61c8778acc40da1af2dc58d21` | `BP` enum (`BP1=1..BPF32=32`), `BRAID_BLOCK_SIZE=32`, `pack_1bit`/`unpack_1bit`, per-block `f32` `scale=amax`, `offset=0`, column-partitioned `BraidedTensor::quantize/dequantize`, `BRAID_PROFILES` (`BRAID_MAX`..`BRAID_RETAIN`), `BraidManager`, `matvec_braided`. |
| `recovered/sovereign-braided-2026/src/quantization/BraidedQuantizer.hpp` | `origin/recovery/sovereign-braided-streamer-20261114` (`f2a792d7c8`) | 1,763 | `042c47f1412f149bcea1ae7fde9f3292241ce7c56e74dfd0cb939740e3d8de77` | Cumulative 2+2+4 bit-plane 8-bit quantizer header (`LEVEL_0_BASE`..`LEVEL_3_FULL`). No BP1. |
| `recovered/sovereign-braided-2026/src/quantization/BraidedQuantizer.cpp` | `origin/recovery/sovereign-braided-streamer-20261114` (`a772801491`) | 6,441 | `ae9ca4e428a5ea2531a48d0d638cd2442096b055b8b09c61956651f3b70dcade` | Implementation of 2+2+4 bit-plane 8-bit quantizer (~4:1 vs FP32). No BP1. |
| `recovered/sovereign-braided-2026/src/masm/RawrXD_UnbraidPipeline.asm` | `origin/recovery/sovereign-braided-streamer-20261114` (`288db21cd0`) | 36,717 | `e3a2c4b2274b3b26b42aed2f2cf058f03e7bb2dfe8e2e5c3bfa66f980716f3b1` | Memory-pressure pipeline stage trampoline bypass engine (not a weight codec). |
| `recovered/sovereign-braided-2026/include/UnbraidPipeline.h` | `origin/recovery/sovereign-braided-streamer-20261114` (`288db21cd0`) | 8,046 | `3d97e73f90b89b327be326364d43f11c0687ba0bda598bfcccec94ef07e791fc` | C header for `RawrXD_UnbraidPipeline.asm`. |
| `F:\rawrxd\src\masm\test_unbraid.exe` | Local untracked binary | 151,552 | `52cd23dd1c79a7bb2f5d4406820867712e619a6b280d2323c6961e5eab1ac7d8` | Test binary for `RawrXD_UnbraidPipeline.asm`. Executed read-only: **OBSERVED** `38 passed, 0 failed` (exit 0); tests stage trampoline bypass, not BP1 weights. |
| `F:\rawrxd\~dev\rawr_braid_test.cpp` | Tracked in `F:\rawrxd` | 14,801 | `3a3143a908dc5cf274582c6bc92a9c2019d80198409cf7d25e5f1742d213e25f` | Functional certification tests for 256-weight block format classifier (`BRAID_LIVE_FORWARD_001`). |
| `F:\rawrxd\~dev\rawrxd\src\rawr_braid_classifier.hpp` | Tracked in `F:\rawrxd` | 5,936 | `74fe7ab056879cd129719961b66ee4d1985ff9f1e04f2e632e352310350c4a1f` | Per-256-weight classifier (`WF_ZERO`, `WF_B1` if density < 0.20, `WF_T3`, `WF_Q3`, `WF_Q4`, `WF_RAW`). |
| `F:\rawrxd\~dev\rawrxd\src\rawr_braid_integration.hpp` | Tracked in `F:\rawrxd` | 14,589 | `ae3a09de14a3e0373c6bd7115d635f15286cca3ca0fad88a3474097a6073f1ce` | Classifier integration header. |
| `F:\rawrxd\src\sbraid_verify.cpp` | Local untracked | 12,946 | `1e45d51b4404dcc9726a48c9a4068e1e2434c7ce84bf508ed0a12a479c05f154` | Verifier for `.sbraid` tiled container format. |
| `F:\rawrxd\src\deep2\K2BraidExecutionPolicy.hpp` | Local untracked | 4,249 | `a0c066c5d5f4e2a23d8130c2d4d6cfbb773036e954e8c8d5423592a624801a8c` | Transient execution policy enum (`BP1..BP8`) above packed GEMV; explicitly states *"NOT a storage format"*. |
| `F:\rawrxd\src\deep2\K2BraidExecutionPolicy.cpp` | Local untracked | 20,689 | `53700d67e36789b7e7f6efe972712e92de0adbaeb6ccc5f4a4fa7f9f971a9265` | Policy selection logic for Deep2. |
| `F:\rawrxd\src\deep2\lavapath\BraidCompletionLaw.hpp` | Local untracked | 700 | `d3c46209225b2d171a048fb9532f017c6b960783b110aa834074417c39396c33` | D2H completion classification macros. |

## Rule-by-Rule Recovery Table

| Rule | Status | Evidence / Citation |
| --- | --- | --- |
| BP1 block size = 32 elements | **RECOVERED** | `recovered/sovereign-braided-2026/src/BraidedQuantizer.hpp:120` (`6b5813a740`): `BRAID_BLOCK_SIZE = 32` |
| BP1 bit order: LSB-first, 8 elems/byte | **RECOVERED** | `BraidedQuantizer.hpp:136-144` (`6b5813a740`): `byte |= (u8)((src[i+b] >= 0.0f ? 1 : 0) << b)` |
| BP1 decode: `bit ? +scale : -scale` | **RECOVERED** | `BraidedQuantizer.hpp:146-153` (`6b5813a740`): `dst[i+b] = ((byte >> b) & 1) ? scale : -scale` |
| Scale granularity & formula: per-32-elem `f32` `amax`, `offset=0` | **RECOVERED** | `BraidedQuantizer.hpp:386-394` (`6b5813a740`): `braid.scales[blk] = (bits <= 4) ? amax : range*0.5f; braid.offsets[blk] = (bits <= 4) ? 0.0f : ...` |
| Zero handling: `0.0f` encodes as bit `1` (`+scale`) | **RECOVERED** | `BraidedQuantizer.hpp:140,150` (`6b5813a740`): `0.0f >= 0.0f` -> bit 1 -> `+scale` (exact `0.0f` only if all 32 elements are `0.0f`) |
| Non-finite (NaN/Inf) handling | **MISSING** | `BraidedQuantizer.hpp:140,386-394` (`6b5813a740`): no NaN/Inf guard exists; specified cleanly in `BP1_BRAID_SPEC.md` |
| Braid partitioning: column-partitioned disjoint strips | **RECOVERED** | `BraidedQuantizer.hpp:344-358,374-382,418-458` (`6b5813a740`): `cols_per_braid = (cols + n_braids - 1) / n_braids`; every `(r, col)` in exactly one braid |
| Predefined profiles (`BRAID_MAX`..`BRAID_RETAIN`) | **RECOVERED** | `BraidedQuantizer.hpp:107-114` (`6b5813a740`): none of the 5 profiles actually selects `BP1` (minimum is `BP2`) |
| `test_unbraid.exe` runtime behavior | **OBSERVED** | Executed `F:\rawrxd\src\masm\test_unbraid.exe` read-only: 38/38 passed (exit 0); pipeline bypass engine, not BP1 codec |
| Persistent `.bp1b` container with per-block SHA-256 & Fabric streaming | **SPECIFIED** | No historical `.bp1b` container existed; newly defined in `docs/bp1/BP1_BRAID_SPEC.md` |
| Correction to pasted 671B math | **RECOVERED/SPECIFIED** | `671,026,419,200` params x 1 bit = `83.88 GB` (`78.12 GiB`), NOT `27 GB`; with per-32-elem `f32` scale = `2.0 bpw` (`167.76 GB`), or `f16` scale = `1.5 bpw` (`125.82 GB`); column-partitioned triple-braid stores `1x` elements, not `3x`. |
