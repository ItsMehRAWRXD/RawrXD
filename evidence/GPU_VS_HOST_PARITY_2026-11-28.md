# GPU-vs-host parity isolation — 2026-11-28

#74 deep2_multitoken_decode_parity:
- GPU default: FAIL (serial vs batched prefill maxAbs ~0.495, hidden ~2.13).
- CPU-only (RAWR_REAP_CPU_ONLY=1): PASS 96.46 s.
- Conclusion: defect is GPU-specific (data path/kernel), not the batched control flow.

Full serial suite CPU-only: 93/93 PASS.
GPU acceptance remains open until the Q4_K data path is corrected.