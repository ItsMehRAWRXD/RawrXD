# Verification — RBM & RME reference implementations

**Date:** 2026-11-25
**Compiler:** g++ (llvm-mingw 20261006, MSVCRT) `-std=c++17 -O2 -Wall -Wextra`
**Result:** both suites compile with **zero warnings** and **pass**.

## RBM (Reverse Bandwidth Model)
```
Budget: 160.00 MB/token
Baseline model: 320.00 TPS
Synthetic optimized: 5120.00 TPS
RBM_ACCEPTANCE PASS
```

## RME (Reverse Model Engine)
```
REVERSE_MODEL_ACCEPTANCE PASS
```

## What this does and does NOT establish

- **Established:** the supplied C++ is correct C++17, compiles warning-free, and its
  internal assertions hold (reverse-budget math, multi-channel accounting, plan
  selection, greedy tree verification, transactional KV, adaptive controller,
  context drafting).
- **NOT established:** any GPU performance. The `5120 TPS` figure is **synthetic**
  (`acceptance = 1.0`, 15 candidates, zero compute/sync cost) — it validates the
  *model*, not achievable R9700 throughput. The RME is a CPU reference planner; the
  Vulkan block-forward, GPU-native KV ownership and stochastic (distribution-
  preserving) verification are **integration-required / not implemented**.

## Relationship to the measured bottleneck

The real, measured lever remains **GPU residency**: decode is bimodal
(~140 t/s fully-resident vs ~11 t/s host-spill) and the mode is environment-
determined, not model-determined. RBM/RME help *budget* traffic and *plan*
speculation, but neither addresses the residency fault. Priority order:

1. Eliminate intermittent host-memory spill → lock FAST mode (≈12× decode, both models).
2. Then apply RME-style block verification on the stable fast baseline.
3. RBM to enforce a per-token traffic budget.

## Reproduce
```powershell
$g = "C:\Users\Garrett\AppData\Local\Microsoft\WinGet\Packages\MartinStorsjo.LLVM-MinGW.MSVCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\llvm-mingw-20261006-msvcrt-x86_64\bin\g++.exe"
$v = "F:\rawrxd\benchmarks\glm-4.7-flash-reap-20261125\verify"
& $g -std=c++17 -O2 -Wall -Wextra "$v\rbm\reverse_bandwidth_test.cpp" -o "$v\rbm\rbm_test.exe"; & "$v\rbm\rbm_test.exe"
& $g -std=c++17 -O2 -Wall -Wextra "$v\rme\reverse_model_test.cpp"      -o "$v\rme\rme_test.exe";  & "$v\rme\rme_test.exe"
```