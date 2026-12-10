## Summary
- **tip2 FIRST_OP**: `L0 ATTN_PRE_O @ tip2` — qwen2 RoPE was NORM; fix NEOX `(i, i+n/2)`; `storeKvRoundTrip` preserved
- **tip2**: `16895` PASS; tip0 `576` / tip1 `23192` preserved; **CONTINUOUS_IDX2=PASS**
- **tip14 FIRST_OP**: `L0_ATTN_PRE_O` maxAbs=`8.68e-4` (Q/K/V MATCH); eng/RuntimeGraph/llama-TF/`-ub1` all argmax **15233**; fixture continuous/default-ubatch **29213**
- **ROOT EXACT16**: `LLAMA_PREFILL_BATCH_VS_TOKENWISE` — needs multi-row Q4_K GEMM (`batchedMatMulCount>0`)
- **FIX attempted**: `generate()`→`prefillBatched` + `batchedAttentionScores` + post-attn F16; tip14 still 15233
- Cont16 first mis `@14`; **EXACT16=0** → `RC2_05_PASS=0` fail-closed
- **PROMOTE=0 CERTIFIED=0 TIP_CLIMB=HOLD DO_NOT_REOPEN_Q4K_ACT=1**; no GPU PASS until CPU EXACT16

## Sequences
- **CPU_16**: `576,23192,16895,63762,374,279,2790,1372,315,821,27035,429,646,387,15233,553`
- **LLAMA_16**: `576,23192,16895,63762,374,279,2790,1372,315,821,27035,429,646,387,29213,323`
- **CPU_LLAMA_FIRST_MIS**: `@14`

## SHAs
- **Branch tip**: `af99d9a4647983bdaf81a9d439193c3316f82954`
- **EXE (BATCH08)**: `BE6E5439640726C4B5E8A73F8F6954919CEF5FC26A819CA6866E8A41BF30A43F`
- **SPV (untouched)**: `ADA48968E30D7BB1A4D849545F4642DC8DF6E1CCB9872F2B63B4491665D52C75`
- Evidence: `evidence/RC2_05_THREEWAY_20261112_190039/RC2_05_SCOREBOARD.txt`
- Bisect: `cpu_llama/batch07_tip14_tf/BISECT_TIP14.txt`

## Test plan
- [x] Teacher-force tip14; name FIRST_OP vs RuntimeGraph
- [x] CPU-only continuous 16 with `RAWR_REAP_CPU_ONLY=1` (2nd generate block)
- [x] Witness NEOX + F16 + idx2 PASS after prefillBatched wire
- [ ] Multi-row Q4_K GEMM prefill → EXACT16
- [ ] Continuous 32 CPU exact; then GPU vs corrected CPU
- [ ] PROMOTE only after EXACT
