# Batch2 M16–M30 — Numerical correctness & tokenizer repair

Model: `DeepSeek-V2-Lite-Chat.Q4_K_M.gguf` (n_embd=2048, 27 layers, MLA 16 heads,
qk_head_dim=192 [nope 128 + rope 64], kv_lora=512, v_head=128, vocab 102400).
Reference oracle: `_sprint_diag/ref_tok1_pos0/pos0` (llama.cpp `llama_dump_intermediate`,
token=1, pos=0). Native: `evidence/RAWRXD_CORE_DLL_NATIVE_E2E_001/diff_pos0d`
(ModelGenieExecutor differential). Alignment logits cos = 0.999965, argmax 185 both.

## TL;DR — answer to "RoPE, quantization, or GQA?"

**Quantization.** The Layer 1 `q` divergence (max_abs 0.120 at head 9 / dim 121) is
dominated by **activation-quantization + accumulation-order noise in the Q4_K Q-projection
matmul** (the q4_K weight × Q8_K activation dot), NOT RoPE and NOT GQA/MLA head mapping.

- RoPE is **identity at position 0** (proven: native `k_rope_raw` == `k_rope`, max_abs 0.0),
  so RoPE cannot cause a pos-0 divergence. NOPE dims (0–127) are no cleaner than ROPE dims
  (128–191) — the error is not rope-selective.
- GQA/head-mapping is **correct**: error is spread across all 16 heads (per-head mean 0.007–0.021),
  cosine 0.99994. A head-mapping/layout swap would collapse cosine and concentrate the error.
  MLA kv_b expansion (k_nope), shared k_rope, and v all match the reference (cos ≥ 0.9994).
- Weight decode is **correct**: the ideal f32 `attn_norm @ Wq` for both sides agree to
  0.0054 rms (which is only the attn_norm input difference). The Q4_K `attn_q.weight` dequant
  is validated (gguf dequant == llama type traits; sane values).

## Root-cause decomposition (Layer 1 q, pre-RoPE Qcur [16×192], pos 0)

```
observed  dq = q_nat - q_ref            : rms 0.02116  max 0.12039
W·Δattn_norm (input-diff propagated)    : rms 0.00544  max 0.02612   -> cos(dq,·)=0.263
residual (dq - W·Δattn_norm)            : rms 0.02041  max 0.11880
  variance in dq explained by attn_norm input difference : 6.92 %
  (noise_nat - noise_ref) rms                              : 0.02041  <- injected at q proj
per-side quant-matmul noise (q - ideal_f32):  llama rms 0.04929 | native rms 0.05080
  cos(noise_ref, noise_nat) = 0.9172   (same scheme; ~8% decorrelation from rounding/order)
```

Interpretation: both engines use the *same* Q4_K×Q8_K quantization scheme (weights identical),
but quantize/accumulate the activation with different rounding/order, producing independent
~0.05-rms rounding noise on each side whose difference (0.020 rms) is the visible divergence.
The upstream `attn_norm` fp-noise (max 1.5e-2, itself inherited from resid2_L0 and amplified by
the small RMSNorm divisor) contributes only ~7% of the q divergence.

Per-element structure of the q error (all 16 heads):

| region | max_abs | mean_abs |
|--------|---------|----------|
| NOPE dims 0–127  | 0.1204 | 0.0185 |
| ROPE dims 128–191| 0.0622 | 0.0112 |

943/3072 elements exceed 0.02; only 1 exceeds 0.10. Broad, low-amplitude, structureless —
the signature of quantization/rounding noise, not a discrete wiring or decode fault.

## Boundary comparison (max_abs / cos) — native vs reference, pos 0

| layer | attn_norm | q | attn_preproj | attn_resid | ffn_norm | resid2 |
|-------|-----------|---|--------------|-----------|----------|--------|
| 0 | 8.6e-6 / 1.000 | 1.0e-5 / 1.000 | 2.4e-4 / 1.000 | 3.5e-4 / 1.000 | 4.2e-4 / 1.000 | 1.8e-3 / 0.999995 |
| 1 | 1.5e-2 / 0.999996 | 1.2e-1 / 0.99994 | 3.7e-3 / 0.99940 | 2.9e-3 / 0.99994 | 2.9e-2 / 0.99979 | 6.1e-3 / 0.99996 |

Layer 0 (dense FFN) matches to f32 precision. Layer 1 q carries the largest single-operator
divergence; it is the *first* operator whose output visibly exceeds 1e-3, but it is not a bug.

## MLA / RoPE / GQA structural verification (M18, M20)

- RoPE identity at pos 0: `k_rope_raw` vs `k_rope` max_abs = 0.0 (correct).
- k_rope shared across all 16 heads: per-head spread = 0.0; ref k rope vs native k_rope_raw
  cos 0.999996 (k-projection quant noise only).
- k_nope from kv_b expansion `MLA_expanded[:, :128]` vs ref `k[:, :128]`: cos 0.999525, max 1.1e-2.
- v: materialized reference `Vcur_cont` == `attn_preproj` (cos 1.000000); native v vs Vcur_cont
  cos 0.999407. (Note: reference `v_L1.bin`/`Vcur_view` is a stale alias view — it does not equal
  the reference's own `attn_preproj`; use `Vcur_cont`/attn_preproj for v. Dump-layout note, not a bug.)

## Quantized-op validation (M24–M26)

- Native Q4_K/Q6_K GEMV (quant_dot_dispatch / FusedKQuantGEMV): dequantizes packed rows with
  ggml type traits and dots against a **Q8_K-quantized** activation (not a stub, not a coarse
  per-row float path). Same scheme llama.cpp uses for `vec_dot_q4_K_q8_K`.
- Q4_K dequant (gguf `quants.dequantize`, a port of llama type traits) validated on
  token_embd (Q4_K) and output.weight (Q6_K): sane min/max/rms; ideal matmul reproduces llama's
  q to quant-noise level (max 0.215 = the q4_K×q8_K matmul noise floor).
- Q2_K present in the file; dequant path is the same type-traits code (no dedicated defect found).

## FFN (M27) and O-projection (M22/M23)

- attn_preproj (attention output before o_proj) L1: cos 0.99940, max 3.7e-3.
- attn_resid (after o_proj + residual) L1: cos 0.99994, max 2.9e-3.
- FFN swiglu/down accumulate quant noise as expected; no gate/down structural defect observed
  (ffn_norm L1 cos 0.99979, resid2 L1 cos 0.99996). FFN error is bounded by the same quant floor.

## Tokenizer (M28–M29)

GGUF metadata (llama.cpp view): tokenizer.ggml.model=gpt2, pre=deepseek-llm,
bos=100000, eos=100001, padding=100001, add_bos=true, add_eos=false, tokens=102400,
context_length=163840. Token IDs are identical between Deep2 and llama.cpp (given). No vocab-ID or
special-token mismatch is evidenced; **no unknown-token fallback repair is warranted** (M29:
repair only if the reference proves the fallback incorrect — it does not).

## Fix applied

**None.** This is a fail-closed result, not an omission:
- Weight decode is correct; RoPE is correct (identity at pos 0); MLA/GQA head mapping is correct;
  Q4_K/Q6_K quantized GEMV is a genuine, equally-accurate kernel.
- The residual divergence is irreducible activation-quant/rounding noise. Forcing bit-identical
  output would require matching llama.cpp's exact SIMD reduction order, which is a
  performance/portability tradeoff, not a correctness repair.
- Native and llama are *equally accurate* vs the f32 ideal (0.051 vs 0.049 rms), so there is no
  accuracy defect for the reference to "prove incorrect".

## Post-fix parity

Unchanged by design (no source change). Existing parity stands:
- Final logits: cos **0.999965**, argmax **185** on both (top-1 identical).
- Layer 0: f32-exact (q 1.0e-5, attn_norm 8.6e-6).
- Worst operator: Layer 1 q 0.120 max / cos 0.99994, characterized above as quantization noise.

## Reproduction

```
py _num_m16_analysis.py        # per-element q characterization + attn_norm input
py _num_m19_wq.py              # extract blk.1.attn_q.weight (Q4_K), reproduce q
py _num_m19_decomp.py          # decomposition: input-diff vs quant-noise
py _num_m17_m22_verify.py      # RoPE identity, MLA expansion, k/v/o-proj boundaries
```

## Files

- `analysis_summary.txt` — consolidated numeric findings.
- `ref_q_L1.npy`, `nat_q_L1.npy`, `ref_attn_norm_L1.npy`, `nat_attn_norm_L1.npy` — arrays used.
- `_num_m16_analysis.py`, `_num_m19_wq.py`, `_num_m19_decomp.py`, `_num_m17_m22_verify.py` — scripts.
- `REPORT.md` — this report.