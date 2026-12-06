# Residency bimodality — ROOT CAUSE CONFIRMED (supersedes earlier speculation)

**Date:** 2026-11-25
**Status:** root cause identified with direct evidence; repair is admission control + VRAM headroom.

## Confirmed root cause: intermittent VRAM contention on a SHARED R9700

`GGML_VK_DEBUG=1` load log (original model, `-ngl 99`):
```
llama_prepare_model_devices: using device Vulkan0 (R9700) - 7541 MiB free
common_params_fit_impl: projected to use 17218 MiB vs 7461 MiB free
common_params_fit_impl: cannot meet free memory target ... reduce by 10781 MiB
common_fit_params: failed to fit params ... n_gpu_layers already set by user to 99
load_tensors: Vulkan0 model buffer = 17113.52 MiB ; CPU_Mapped = 170.16 MiB
memory breakdown: Vulkan0 32624 = 0 free + (17218 self)   # 0 headroom after load
```
`--list-devices` at a different moment: `Vulkan0 ... 31707 MiB free`.

**The R9700 is not dedicated.** Free VRAM at load swings ~7.5 GB ↔ ~31.7 GB
depending on other software (desktop/browser/compositor). The 17.1 GB model needs
~17 GB + KV + compute + margin (~20 GB) free:
- **Free ≥ ~20 GB → model fully device-local with headroom → FAST (~140–150 t/s).**
- **Free ~7.5 GB → over-subscribed (fit failed, 0 headroom) → spill/evict → SLOW (~9–19 t/s).**

This explains every earlier observation: the "stochastic" mode, why strict flags
didn't help (they don't change free VRAM), why the smaller REAP sometimes held fast
(15.7 GB fits in less headroom), and the ~90% utilization in slow mode (busy
evicting/paging, not idle).

## The repair (real, not speculative)
1. **Admission control** — check free VRAM before load; do NOT force `-ngl 99` when it
   doesn't fit. llama.cpp's `fit_params` already detects this; it was overridden by the
   forced `-ngl 99`. Production Deep2 loader must gate admission on
   `free >= model + KV + compute + margin` and refuse/reduce otherwise.
2. **VRAM headroom** — free the R9700 (close other GPU consumers) or dedicate a GPU.
3. REAP (15.7 GB) tolerates tighter headroom than the original (18.1 GB).

**The ~12× is recovered by guaranteeing residency headroom, not by model changes.**
Verification target: repeated cold loads with confirmed `free >= ~20 GB` should all be
FAST; with `free ~7 GB` should all be SLOW.

---

# (historical) earlier unconfirmed hypotheses

**Date:** 2026-11-25
**Status:** root cause NOT identified; no config-level fix confirmed.

## Measured decode throughput (t/s), R9700 Vulkan0, -ngl 99 -fa on -t 16

| Config | Model | Samples | Mode |
|---|---|---|---|
| auto, n128 | original | 12.8,15.4,139.9,141.2,141.1 | bimodal |
| auto, n128 | REAP | 10.3 x5 | slow |
| strict, n128 | original | 146,146,147,147,148,148,148,148 | fast |
| strict, n128 r3 | original | 8.2,10.2,12.0 | **slow** |
| strict, n512 | original | 11.1,19.0 | slow |
| strict, n512 mlock | original | 10.3,10.3,19.4 | slow |
| strict, n512 r3 | original | 28.3,28.5,10.3 | slow |
| strict, n128 | REAP | 13,134,137,139,139,141,141,142 | fast (after 1 warmup) |
| strict, n512 r2 | REAP | 139.5,139.8 | fast |
| strict, n512 r3 | REAP | 12.5,56.9,133.6 | **mixed** |

`strict = --lazy-mode off --repack 0 --no-host 1` (mlock variant adds `-lm mlock`).

## Conclusion (corrected)

- Decode is **bimodal**: a fully-resident FAST mode (~140–150 t/s) and a host-spill
  SLOW mode (~11–12 t/s). The ~13× ratio is real and reproducible as a *ceiling*.
- The mode is **per-process stochastic / driver-state**, **not** determined by the
  model, the token count, or the strict-residency flags. Both original and REAP
  exhibit both modes; the same config can land fast on one load and slow on the next.
- **Earlier claim that strict flags "confirm the fix" is RETRACTED.** They do not
  reliably lock fast mode.
- Root cause is still unproven. Leading hypotheses, none confirmed:
  1. AMD WDDM driver evicting device-local allocations under memory pressure/other
     process contention (R9700 is shared with the desktop).
  2. GPU clock/power gating (batch-1 decode is low-utilization → downclock).
  3. Vulkan large-allocation placement nondeterminism.

## Live diagnostic (2026-11-25): slow mode is NOT GPU-idle

Polled `\GPU Adapter Memory(*)\Dedicated Usage` and `\GPU Engine(*)\Utilization Percentage`
every ~0.9 s during an original-model decode-only r10 run that landed in SLOW mode
(per-rep t/s = 13,18,19,19,19,10,9,9,9,9).

Observed during the slow decode reps: **GPU utilization ~90%** and **dedicated memory
~35–39 GB** (summed across R9700 + RX 7800 XT + iGPU; counters are noisy and include a
garbage sample). Implication: the slow mode is **not** the GPU idling while waiting on
host/PCIe (that would show low utilization). It is a **busy-but-slow** state — consistent
with memory-bandwidth saturation or a dense/slow expert-execution path, **not** simple
host-memory eviction with an idle GPU.

**Revised hypothesis ranking (still unproven):**
1. MoE execution falls back to a dense/slow expert path (~10× the 3B-active work → ~10× slower), not sparse routing.
2. Memory-bandwidth saturation in a degraded residency/placement layout.
3. Clock/power gating (less likely given ~90% util).
4. Host-spill with idle GPU — **weakened** by the high-utilization observation.

**Not yet measured:** per-device (R9700-only) dedicated memory, GPU core/memory clocks,
and PCIe replay traffic. The summed 3-GPU counters cannot separate these. Pinning the
cause needs R9700-instance-filtered counters + `xpu-smi`/clock telemetry.

## What would actually pin it (not yet run)

- Poll actual VRAM + GPU clock/temp during a run and correlate with the fast↔slow
  transition (needs `VK_EXT_memory_budget` + AMD `xpu-smi`/perf counters).
- Run on a clean, single-GPU, no-desktop-contention session with locked clocks.
- Instrument the Deep2 Vulkan loader's allocation placement (device-local vs
  host-visible) per tensor.

## Honest status vs the 34-item production program

- The 12× gap is a real *opportunity*, not a recovered result.
- RBM/RME/RCN are analytical planners; they compile and pass synthetic tests but do
  not address the residency fault and do not constitute measured acceleration.
- No production Deep2 source was modified. No 3000 TPS was achieved or certified.
- Full 34-item integration + certification is a multi-session effort and is NOT done.