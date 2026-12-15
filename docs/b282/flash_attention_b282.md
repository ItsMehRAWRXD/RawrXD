# B282 Flash-Attention AVX2 optimisation (kernels/flash_attn_avx2.cc)

Target unchanged: >= 10x over the FP32 reference attention (seq=4096, head_dim=64), gate in
`.github/workflows/performance.yml` (target = 10.0).

## Profile of the previous kernel
* CI (windows-latest, MSVC /O2, run 47933702148, job 147028595979): 3.42x and 3.49x.
* Box (Xeon, GCC 14 -O2 -mavx2 -mfma): 3.85x.
* Per key it did 2 scalar `std::exp`, a full read-modify-write rescale of the output row, and a
  horizontal-sum dot product, so each K/V row was used by a single query row.

## Changes
* FlashAttention-2 style tiling: 4 query rows x 64-key blocks; K transposed once into a d-major
  panel (O(seq*d) extra memory; still no seq x seq matrix).
* 4x16 register-blocked micro-kernels for S = QK^T and O += PV.
* Online softmax max/correction once per key block; vectorised Cephes `exp`.
* Head-dim reduction in 16-wide chunks (blocked summation) keeps fp32 error equivalent to the
  previous kernel's split accumulators (amp=8, head_dim=256: 5.8e-5 vs 3.9e-5 previous; the
  first draft without it was 1.9e-4).
* head_dim not a multiple of 16 or > 256 uses the exact scalar online-softmax path (the previous
  AVX2 path silently read out of bounds for head_dim % 8 != 0).

## Correctness gate (new, in tests/bench_flash_attn.cpp)
The benchmark now returns 2 (fails) unless the kernel matches the reference within 1e-4 max-abs
at seq=512/head_dim=64 and on a sweep of seq {1,3,5,63,65,130} x head_dim {8..256}.

## Local results (box, single thread, not CI)
| Compiler | Baseline (5 iters) | Flash | Speedup |
| --- | --- | --- | --- |
| GCC 14 -O2 | 6960 ms | 397 ms | 17.55x |
| Clang -O2 | 8570 ms | 394 ms | 21.78x |

MSVC/windows-latest result: see the performance.yml benchmark-baseline job on PR #258.
