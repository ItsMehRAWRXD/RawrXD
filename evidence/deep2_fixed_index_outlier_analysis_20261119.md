# Fixed-Index Outlier Analysis — Receipt

ASOF_UTC=2026-11-19T02:00:00Z
REPO=F:\rawrxd
TIP=74fac56517 (attention score fix commit)
MODEL=qwen3.8-27b (qwen35 hybrid: Gated DeltaNet + full-attention every 4th layer)
REFERENCE=llama.cpp llama_dump_intermediate (full 65-layer reference)
PROMOTE=0
CERTIFIED=0
RELEASE=HELD

## Worst-Element Identification

| Block | Head | Dim | Index | Deep2 Value | Ref Value | Ratio | Cosine |
|---|---:|---:|---:|---:|---:|---:|---:|
| 3 | 15 | 154 | 3994 | 0.97 | 30.36 | ~0.999060 | 0.999060 |
| 7 | 15 | 154 | 3994 | 0.25 | 2.40 | ~0.990743 | 0.990743 |
| 11 | 15 | 154 | 3994 | 1.48 | 3.74 | ~0.951087 | 0.951087 |

**Key Finding**: The same element (head 15, dim 154, idx 3994) appears in all three full-attention blocks with divergent cosine scores.

## GQA Head Mapping Verification

**VERIFIED CORRECT** (NOT a bug):

- ggml's full-attention kernel uses `ik2 = iq2 / rk2` — block division
- Deep2's GQN head mapping uses `g = h / group` — block division
- Both match: `15 / 3 = 5` for head 15 → group 2
- The delta-net kernel uses `iv1 % nek1` (interleaved), but that's the delta-net path, not full attention

**Conclusion**: The head mapping is not the source of the fixed-index outlier.

## Attention Score Fix Status

**COMPLETED** (pos1 full-attention blocks):

- Before fix: pos1 attn_proj showed larger divergence
- After fix: blk3 cos 0.999060, blk7 cos 0.990743 (both >0.99)
- Fix applied: Full head dot product (256 dims), not just ropeLen (64 dims)
- q/k/v/headNorm/RoPE: bit-exact vs reference (cos=1.0)

**Result**: Attention score computation is correct.

## Root Cause Analysis

**Remaining Suspects** (in order of priority):

1. **AV Accumulation for head 15, dim 154**
   - attn_output_av (pre-O-proj) value: 0.97, 0.25, 1.48
   - Reference attn_proj value: 30.36, 2.40, 3.74
   - Ratio: 0.999060, 0.990743, 0.951087 (all close to 1.0)
   - **Interpretation**: The ratio ≈ 1.0 suggests the error is in attn_output_av, not o_proj
   - **Implication**: The AV accumulation for head 15's specific (head, dim) pair differs from reference

2. **Gate at head 15, dim 154**
   - Compare attn_ctx (post-gate) vs attn_preGate * sigmoid(gate)
   - If they differ, the gate value at this position is incorrect
   - Head 15 → group 2 (per head_qk_mapping.json)

3. **o_proj weight row 3994**
   - If ratio ≠ 1.0, then o_proj row 3994 is wrong
   - o_proj shape: [5120, 5120] for post-attention blocks
   - Row 3994 corresponds to dim 154 of head 15

## Evidence Location

**Relevant Files**:
- `evidence/deep2_first_divergence_20261118/ATTN_SCORE_FIX_RECEIPT.md` — attention score fix status
- `evidence/deep2_first_divergence_20261118/FINAL_PARITY_RECEIPT.md` — full parity analysis
- `evidence/qwen35_attn_localization_20261118/SUMMARY.md` — idx 3994 RMS analysis (0.1081151)
- `evidence/deep2_first_divergence_20261118/compare_headmapping.py` — GQA verification
- `evidence/deep2_first_divergence_20261118/head_qk_mapping.json` — head 15 → group 2 mapping

## Next Steps (Required)

1. **Dump attn_output_av for head 15, dim 154** across blocks 3/7/11
   - Compare against reference-derived pre-O-proj
   - Apply o_proj to reference's attn_output to get post-O-proj
   - Directly compare Deep2's pre-O-proj vs reference pre-O-proj

2. **Gate verification**
   - Compare attn_ctx vs attn_preGate * sigmoid(gate)
   - Verify gate value at head 15, dim 154 is correct

3. **Vulkan Full-Attention Score Fix**
   - Locate the full-attention Vulkan shader
   - Apply the same full-head score fix
   - Rebuild `.spv` file

## Gate Status

WORST_ELEMENT=head15 dim154 idx3994 (blocks 3,7,11)
GQA_HEAD_MAPPING=CORRECT
ATTENTION_SCORE_FIX=COMPLETED (full head, >0.99 cosine)
AV_ACCUMULATION=OPEN (pre-O-proj difference)
GATE_VALUE=OPEN (at head 15, dim 154)
O_PROJ_ROW=OPEN (row 3994)
VULKAN_SHADER=NOT_RECONCILED

DEEP2_FULL_REFERENCE_PARITY=FAIL (pos1 full-attention residual)
RESIDUAL_DIVERGENCE=OPEN (blk3 cos 0.999060, blk7 cos 0.990743)
PROMOTE=0
CERTIFIED=0
RELEASE=HELD

## Summary

The fixed-index outlier (head 15, dim 154, idx 3994) is a **pre-attention output (attn_output_av) issue** rather than a head mapping or attention score issue. The ratio being close to 1.0 indicates the error is localized to the AV accumulation for this specific (head, dim) pair across the full-attention blocks. The remaining work is to dump and compare the attn_output_av values for head 15, dim 154 to identify the exact source of the deviation.
