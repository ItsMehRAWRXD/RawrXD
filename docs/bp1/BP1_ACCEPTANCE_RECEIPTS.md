# RawrXD BP1 Triple-Braid Acceptance Receipts & B05/671B Measurements

Generated: 2026-12-26 (America/New_York)
Branch: `bp1/braid-stream-masm-20261226` (off `origin/fabric/nu3200-masm-20261226` @ `760487be43`)
Holds: `PROMOTE=0`, `CERTIFIED=0`, `RELEASE=HELD`, `MODEL_RETIREMENT=PROHIBITED`
End-to-end inference quality (perplexity / token agreement): **UNVERIFIED** (only tensor-level reconstruction error was measured).

## 1. Commit-Specific Milestone Receipts

| MILESTONE_ID | COMMIT_SHA | TEST_COMMAND | EXIT_CODE | CI_RUN_URL | STATUS |
| --- | --- | --- | ---: | --- | --- |
| BP1-M1-LEDGER | `293253373b2038421bd12cb0e9c118f1d6e5fd44` | Read-only git history recovery (`origin/recovery/sovereign-braided-streamer-20261114` @ `288db21cd0`) + `F:\rawrxd\src\masm\test_unbraid.exe` (38/38 pass) | 0 | local only | PASS |
| BP1-M2-SPEC | `7b1dc1d644560b1c719c422737bf5d046facbdb9` | Spec authored (`docs/bp1/BP1_BRAID_SPEC.md`) with provenance tags | 0 | local only | PASS |
| BP1-M3-CODEC | `40e4620f2dbbcea8c8e1ea0f9a4851d66399d791` | `ml64 /nologo /c /W3 /WX /IE:\rawrxd-bp1-braid\src\bp1 /FoE:\rawrxd-bp1-braid-out\obj\bp1_codec.obj E:\rawrxd-bp1-braid\src\bp1\bp1_codec.asm` | 0 | local only | PASS |
| BP1-M4-DEQUANT | `ffa8aa555f94f89d545889a3b814b40de27d16c1` | `ml64 /nologo /c /W3 /WX /IE:\rawrxd-bp1-braid\src\bp1 /FoE:\rawrxd-bp1-braid-out\obj\dequant_ggml.obj E:\rawrxd-bp1-braid\src\bp1\dequant_ggml.asm` | 0 | local only | PASS |
| BP1-M5-STREAM | `c09140940464501c5e222a08ea238a8df19b9ef6` | `ml64 /nologo /c /W3 /WX /IE:\rawrxd-bp1-braid\src\bp1 /IE:\rawrxd-bp1-braid\src\fabric /FoE:\rawrxd-bp1-braid-out\obj\braid_stream.obj E:\rawrxd-bp1-braid\src\bp1\braid_stream.asm` | 0 | local only | PASS |
| BP1-M6-WRITER | `38be7e29d19cb73f6f2da39eade8c85947be44b6` | `ml64 /nologo /c /W3 /WX /IE:\rawrxd-bp1-braid\src\bp1 /IE:\rawrxd-bp1-braid\src\fabric /FoE:\rawrxd-bp1-braid-out\obj\braid_writer.obj E:\rawrxd-bp1-braid\src\bp1\braid_writer.asm` | 0 | local only | PASS |
| BP1-B01 | `6792c9f657141d6c1401cea26c82970dbdede61a` | `E:\rawrxd-bp1-braid-out\test_b01_roundtrip.exe` + independent .NET reference check (627 floats, AVX2=1, nonfinite=4, bit-exact encode+decode) | 0 | local only | PASS |
| BP1-B02 | `bc23440a70e29308d66211eb6743078fac2552e8` | `E:\rawrxd-bp1-braid-out\test_b02_b03_braid.exe` (97x313 partition visit==1; 2x encode SHA-256 `906be806dd9268f245ff1de38d1eaa1eaf5e88aa5728e0bf077666a2c1e49988`) | 0 | local only | PASS |
| BP1-B03 | `bc23440a70e29308d66211eb6743078fac2552e8` | `E:\rawrxd-bp1-braid-out\test_b02_b03_braid.exe` (reverse-order random-access block decode via Fabric leases + SHA-256 bit-exact vs full decode) | 0 | local only | PASS |
| BP1-B04 | `647e1409ad5e2df34317b17bcdd57ff264789ff0` | `E:\rawrxd-bp1-braid-out\test_b04_b05_kimi.exe` (fixed 1 MiB tile across 1,376,256 Fabric-leased blocks on 22.55 GB FP32 tensor; PeakWS=4.90 MiB via `K32GetProcessMemoryInfo`) | 0 | local only | PASS |
| BP1-B05 | `647e1409ad5e2df34317b17bcdd57ff264789ff0` | `E:\rawrxd-bp1-braid-out\test_b04_b05_kimi.exe` on real Kimi-K2-Instruct-0905 Q4_K_M tensors (attention, dense FFN, router F32, full 384-expert routed FFN) | 0 | local only | PASS |

## 2. B05 Real Kimi-K2-Instruct-0905 Q4_K_M Size & Reconstruction Error Table

Source shard: `F:\OllamaModels\Kimi-K2-Instruct-0905-GGUF\Q4_K_M\Kimi-K2-Instruct-0905-Q4_K_M-00001-of-00013.gguf` (untouched, read-only).
Encoded outputs: `E:\rawrxd-bp1-braid-out\*.bp1b` (total directory size: `1.413 GiB`, cap `20.0 GiB`).

| Tensor | Role | GGML Type | Elements | Source Bytes | Encoded `.bp1b` Bytes (incl. f32 scales, index & SHA-256) | Bits/Weight | Ratio vs Source | Relative L2 Error | Cosine Similarity | Max Abs Error | Blocks Verified | Peak WS (B04, 1 MiB tile) | Wall Time |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `blk.0.attn_q_a.weight` | Attention | Q4_K (12) | 11,010,048 | 6,193,152 | 2,881,936 | 2.0940 | 0.4653x | 1.726563 | 0.790099 | 0.203074 | 2,690 / 2,690 | 4.94 MiB | 0.16 s |
| `blk.0.ffn_gate.weight` | Dense FFN | Q4_K (12) | 132,120,576 | 74,317,824 | 34,578,736 | 2.0938 | 0.4653x | 1.700377 | 0.792809 | 0.624041 | 32,256 / 32,256 | 4.95 MiB | 1.28 s |
| `blk.1.ffn_gate_inp.weight` | MoE Router | F32 (0) | 2,752,512 | 11,010,048 | 720,784 | 2.0949 | 0.0655x | 1.924446 | 0.767500 | 1.890420 | 674 / 674 | 4.95 MiB | 0.07 s |
| `blk.1.ffn_gate_exps[0]` | Routed Expert 0 | Q4_K (12) | 14,680,064 | 8,257,536 | 3,842,352 | 2.0939 | 0.4653x | 1.737024 | 0.788971 | 0.670891 | 3,584 / 3,584 | 4.94 MiB | 0.19 s |
| `blk.1.ffn_gate_exps.weight` | Routed Expert FULL (384x) | Q4_K (12) | 5,637,144,576 | 3,170,893,824 | 1,475,346,736 | 2.0938 | 0.4653x | 1.735802 | 0.789146 | 0.670891 | 1,376,256 / 1,376,256 | 4.90 MiB | 63.37 s |

*Note on reconstruction error*: With `scale = amax` (recovered from `BraidedQuantizer.hpp:393`), cosine similarity on near-Gaussian transformer weights is ~0.79 (matching theoretical `sqrt(2/pi) = 0.7979`), while `amax` overestimates typical magnitude by ~2.1x, yielding relative L2 error ~1.70–1.92. Zero non-finite values were encountered (`NonFin=0` on all 5 runs).

## 3. DeepSeek-R1 671B Exact Real Projections (Header-Only Census, Not Encoded)

Location: `F:\OllamaModels\DeepSeek-R1-Q4_K_M-COMPLETE\DeepSeek-R1-Q4_K_M-00001-of-00011.gguf` .. `00011-of-00011.gguf` (11 shards).
- Total GGUF file bytes: `404,430,188,064` B (`376.655 GiB` / `404.43 GB`)
- Total tensors: `1,025` (361 F32 = `107,451,904` params; 606 Q4_K = `567,730,962,432` params; 58 Q6_K = `103,188,004,864` params)
- Exact total parameters: `671,026,419,200` (`671.026 B`)
- Exact 32-element BP1 groups under column-partitioned triple-braid: `20,969,578,795`

| Representation | Effective Bits/Weight | Exact Projected Bytes | Size (GiB) | Size (GB, 10^9) | Reduction vs FP32 (2,684.11 GB) | Reduction vs Q4_K_M (404.43 GB) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Raw 1-bit signs only (no scales/index) | 1.0000 | 83,878,302,400 | 78.118 GiB | 83.88 GB | 96.88% | 79.26% |
| BP1 + F16 scale/32-group (no hashes/index) | 1.5000 | 125,817,472,770 | 117.177 GiB | 125.82 GB | 95.31% | 68.89% |
| BP1 + F32 scale/32-group (recovered `BraidedQuantizer.hpp`, no offsets/hashes) | 2.0000 | 167,756,630,360 | 156.236 GiB | 167.76 GB | 93.75% | 58.52% |
| Full `.bp1b` v1 triple-braid container (F32 scale + 48B dir/SHA-256 per 4096-elem block + header + 1025-tensor index) | 2.0938 | ~175,620,400,000 | ~163.56 GiB | ~175.62 GB | 93.46% | 56.58% |
| Non-partitioned 3x redundant BP1 (if braids did NOT partition weights) | 3.0000 (signs only) | 251,634,907,200 | 234.353 GiB | 251.63 GB | 90.63% | 37.78% |

*Correction verified*: The pasted claim of `~26.8 GB` for 671B BP1 was off by >3x for raw signs alone (`83.88 GB`) and >6.5x for a full verifiable `.bp1b` container (`~175.62 GB`).
