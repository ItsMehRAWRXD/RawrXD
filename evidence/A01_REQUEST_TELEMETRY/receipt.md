# A01 — REQUEST TELEMETRY RUNTIME ACCEPTANCE RECEIPT

- **Source revision:** `cd122a94a8`
- **Date:** 2026-12-04
- **Executables:**
  - `build-n02\deep2_production_generate_verify.exe` (built 2026-12-04 03:26)
  - `build-n02\deep2_argmax_summary_fixtures.exe` (built 2026-12-04 03:26)
- **Model:** `F:\rawrxd\llama3.2-3b-Q2_K.gguf` (1,363,935,456 bytes; arch `llama`; 28 layers; hidden 4096; vocab 128256)
- **Physical GPUs:** `AMD Radeon AI PRO R9700` (vendor 0x1002, device 0x7551, 31.86 GB) + `AMD Radeon RX 7800 XT` (device 0x747E, 15.98 GB)
- **Host:** Ryzen 9 9950X3D, 32-thread pool, AVX512F/BW/DQ/VNNI

## Configuration
All runs: `deep2_production_generate_verify <model> 32 "The capital of France is" <arg4>`.
- T01 arg4=`cpu` → pre-init `RAWR_REAP_CPU_ONLY=1` (Vulkan disabled before load).
- T02 arg4=`R9700` + env `RAWRXD_DISABLE_NATIVE_GREEDY=1` (GPU transformer preserved, native greedy disabled).
- T03 arg4=`R9700` (native greedy enabled).

## A01-T01 — CPU negative control — **PASS** (exit 0)
```
REQ_SUMMARY attempts=0 completions=0 dispatch_failures=0 rejections=0 publications=0 logical_bytes=0
            full_logit=0 full_logit_bytes=0 legacy=0 cpu=32 unexpected_legacy=0 unexpected_cpu=0
TOKENS: 12366 11 902 374 1101 279 6864 315 9822 13 578 3363 315 12366 374 11495
PROD_GENERATE generated=32 stop=COMPLETED greedy=1
```
Zero native summary attempts/completions/publications/bytes; zero GPU full-logit readbacks; zero unexpected fallback. Intentional CPU execution recorded separately (`cpu=32`). **Matches required matrix.**

## A01-T02 — Native-disabled GPU control — **FAIL (runtime, reproduced 2×)** (exit -1)
```
[Deep2Engine] Context length from metadata: 131072 tokens
EXIT=-1   (abnormal termination before generation)
```
The native-disabled **legacy full-logit readback path terminates abnormally** (exit 255/-1) immediately after model metadata load, before token generation, on `llama3.2-3b-Q2_K.gguf`. Reproduced twice. This is a real defect in the legacy full-logit path, not a counter problem. **Recorded as an unresolved limitation.** No counter values were fabricated for this case.

## A01-T03 — Native GPU control — **PASS** (exit 0)
```
REQ_SUMMARY attempts=32 completions=32 dispatch_failures=0 rejections=0 publications=32 logical_bytes=640
            full_logit=0 full_logit_bytes=0 legacy=0 cpu=0 unexpected_legacy=0 unexpected_cpu=0
TOKENS: 12366 11 902 374 1101 279 6864 315 9822 13 578 3363 315 12366 374 11495
STATS tps=9.066 prefill_tps=4.600 decode_tps=13.100
PROD_GENERATE generated=32 stop=COMPLETED greedy=1
```
**Matches the required matrix exactly:** attempts=32, completions=32, dispatch_failures=0, rejections=0, publications=32, logical_bytes=640, full_logit=0, full_logit_bytes=0, unexpected_legacy=0, unexpected_cpu=0.
**CPU↔GPU parity:** the generated token sequence is byte-identical to the T01 CPU control.

## A01-T04 — Numerical rejection — **NOT RUN (limitation)**
The production verify harness exposes no controlled numerical-rejection injection flag. Not fabricated. Requires a dedicated fault-injection driver (tracked under A03 N20).

## A01-T05 — Request lifecycle — **NOT RUN (limitation)**
The verify harness performs a single request per process; it does not expose consecutive in-process requests, cancellation, or undersized-buffer export. Synchronized snapshot retrieval is implemented (`Deep2_GetRequestSummaryCounters`) but multi-request lifecycle is not exercised by this executable. Tracked under A02.

## A01-T06 — Transfer attribution — **PARTIAL (source-verified, not runtime-isolated)**
`opSubmits` increments on the native full-logit dispatch path; the native summary path (T03) shows `full_logit=0` with `publications=32`, i.e. no full-logit readback is counted when the native summary is used. A dedicated boundary instrument to prove the increment corresponds specifically to a completed device-to-host transfer is not present in this harness. Documented; not claimed as proven.

## A01-T07 — Regression (numerical fixtures) — **PASS** (exit 0)
```
N01..N20 ... PASS
NUMERICAL_FIXTURES pass=20 fail=0 (20 total)
NUMERICAL_FIXTURES_PASS
```

## Summary
| Test | Result |
|---|---|
| T01 CPU negative control | **PASS** |
| T02 native-disabled GPU | **FAIL (runtime defect, legacy full-logit path)** |
| T03 native GPU | **PASS** (matrix exact, CPU↔GPU parity) |
| T04 numerical rejection | NOT RUN (no injection flag) |
| T05 request lifecycle | NOT RUN (single-request harness) |
| T06 transfer attribution | PARTIAL (source-verified only) |
| T07 numerical fixtures | **PASS (20/20)** |

**A01 runtime status: PARTIAL ACCEPTANCE.** Positive control (T03) and negative control (T01) pass with exact matrix conformance and CPU↔GPU token parity; fixtures pass 20/20. T02 exposes a real legacy-path runtime defect. T04–T06 require dedicated harnesses and are not claimed.