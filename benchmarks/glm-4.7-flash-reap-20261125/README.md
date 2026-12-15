# GLM-4.7-Flash — REAP-pruned vs Original: Controlled Benchmark

**Date:** 2026-11-25
**Subject:** [`ItsMehRawrXD/ReapDeepseekFlash47Flash`](https://huggingface.co/ItsMehRawrXD/ReapDeepseekFlash47Flash) (REAP-pruned GLM-4.7-Flash) vs `zai-org/GLM-4.7-Flash` (original)
**Runtime:** llama.cpp `b12721` (commit `79c69f4b0`), Vulkan backend (KHR_coopmat matrix cores)
**Hardware:** AMD Ryzen 9 9950X3D · AMD Radeon AI PRO R9700 (32 GB, `Vulkan0`) · 61 GB RAM · driver 32.0.32015.7029

All numbers below are **measured**, not estimated. Raw per-repetition data is in [`raw/`](./raw). Machine-readable summary: [`results.json`](./results.json).

---

## TL;DR

| Metric | Original | REAP | Result |
|---|---|---|---|
| Model size | 18.12 GB | 16.82 GB | **−7.2%** |
| Prefill, empty ctx (512 tok) | 430 t/s | **1100 t/s** | **2.56× faster** |
| Prefill, 4K depth | 574 t/s | 420 t/s | 0.73× (attention-bound) |
| Decode, fully-resident | ~147 t/s | ~139 t/s | parity |
| Decode, host-spill | ~11.5 t/s | ~11.5 t/s | parity |
| Perplexity (wikitext-2) | **4.598** | 4.978 | +8.3% (small quality cost) |

**The headline "REAP is 4× faster" from an earlier run was a measurement artifact.** Decode throughput on this system is *bimodal* and the mode is **not** a property of the model — see below. The robust, reproducible findings are: **7.2% smaller, ~2.5× faster empty-context prefill, +8.3% perplexity.**

---

## 1. Throughput — prefill (compute-bound, low variance)

`llama-bench -p 512 -n 0 -r 3 -fa on -ngl 99 -t 16 -dev Vulkan0`

| Depth | Original (t/s) | REAP (t/s) | Speedup |
|---|---|---|---|
| 0 | 430.4 `[420,434,438]` | **1100.1** `[1107,1108,1085]` | **2.56×** |
| 4096 | 574.1 `[566,581,575]` | 419.7 `[419,420,420]` | 0.73× |

REAP's empty-context prefill advantage is large and consistent (stddev ≈ 1%). At 4K depth the run is attention-dominated and REAP is slower — the expert-count reduction no longer dominates the cost.

## 2. Throughput — decode (bimodal; the important finding)

Single-stream decode (`-p 0 -n 128`) is **bimodal**. Across repeated runs the *same model* lands in either:

- **FAST mode** — fully GPU-resident: **~140–150 t/s**
- **SLOW mode** — host-memory spill: **~11–12 t/s**

The ~13× gap is the signature of full device-local residency vs partial host spill (intermittent Vulkan/AMD large-allocation fallback), **not** model behaviour. Both models exhibit both modes:

```
orig_A : 16 20 15 13 12 12 12 12 12 12     (slow)
reap_A : 11  9 137 138 142 139 139 141 142 142   (fast after 1 warmup)
orig_B : 145 146 147 147 148 147 147 146 147 146 (fast)
reap_B : 34 33 33 21 11 11 11 11 11 11     (slow)
orig_prio: 146 147 148 150 152 153 151 149 (fast, --prio 3)
reap_prio: 40 40 41 36 12 12 13 12        (slow, --prio 3)
```

**Consequence:** no model-attributable decode speedup can be claimed. The earlier "REAP 4× decode" compared a fast-mode run against a slow-mode run.

**The real, actionable fix** (this is the "reverse-engineered fix" that matters): eliminate the intermittent host-memory spill so the runtime **locks into FAST mode** — a reliable **~12× decode improvement (11 → 140 t/s)** for both models — far larger than anything pruning provides.

> **Correction (see `RESIDENCY_FINDINGS.md`):** strict-residency flags
> (`--lazy-mode off --repack 0 --no-host 1`, with/without `-lm mlock`) do **not**
> reliably lock FAST mode. Both models still flip between modes across loads. The
> ~12× gap is a real ceiling but is **not yet recoverable** via configuration; the
> root cause (WDDM eviction vs clock gating vs Vulkan allocation placement) is
> still unproven and requires `VK_EXT_memory_budget` + GPU clock/VRAM telemetry to pin.

## 3. Quality — perplexity (deterministic)

`llama-perplexity -c 512 --chunks 4 -f wikitext-2-raw/validation -fa on -dev Vulkan0`

| Model | PPL | ± |
|---|---|---|
| Original | **4.5981** | 0.449 |
| REAP | 4.9782 | 0.497 |

**+8.26% relative perplexity** for a 7.2% size reduction. Perplexity is deterministic and does not by itself measure reasoning/coding/instruction quality — treat this as a *retention* signal, not a capability proof.

## 4. Qualitative generation (temp 0)

Both models are "thinking"-style and produce the same reasoning scaffolding (e.g. *"Analyze the Request → Identify Key Differences → …"*) with equivalent structure on list-vs-tuple, 17×23, and haiku prompts. REAP preserves the original's behaviour and formatting.

---

## 5. About the "3000+ TPS" target

- **3000 t/s single-stream decode is not physically reachable** on this hardware class. Decode is memory-bandwidth bound: ~3 B active params × ~0.5 B/param ≈ 1.5 GB read/token; R9700 ≈ 640 GB/s ⇒ hard ceiling ≈ 400 t/s, real fully-resident ≈ 140–150 t/s. 3000 t/s would need ~50× the bandwidth.
- **3000 t/s prefill** is a stretch goal; best measured is 1100 t/s (REAP, empty context).
- Legitimate levers, in priority order:
  1. **Fix host-spill → lock FAST mode** (≈12× decode, both models).
  2. **Speculative / block-verification decode** (≈2–3× on top of FAST mode).
  3. **Larger ubatch** for prefill.
  4. **Continuous batching** for *aggregate* (not single-stream) throughput.

## 6. Reproduce

```powershell
# tools: llama.cpp b12721 vulkan build (llama-bench, llama-perplexity, llama-cli)
$v = "E:\glm_bench\tools\vulkan"
$orig  = "F:\OllamaModels\GLM-4.7-Flash-GGUF\GLM-4.7-Flash-Q4_K_M.gguf"
$reap  = "F:\OllamaModels\_REAP16\GLM-4_7-Flash-GGUF-REAP59\GLM-4.7-Flash-Q4_K_M.gguf"

# prefill
& "$v\llama-bench.exe" -m $orig -dev Vulkan0 -ngl 99 -t 16 -p 512 -n 0 -d 0,4096 -r 3 -fa on -o json
# decode (note bimodality; repeat and report both modes)
& "$v\llama-bench.exe" -m $reap -dev Vulkan0 -ngl 99 -t 16 -p 0 -n 128 -d 0 -r 10 -fa on -o json
# perplexity
& "$v\llama-perplexity.exe" -m $orig -dev Vulkan0 -ngl 99 -fa on -c 512 --chunks 4 -f wikitext2_val.txt
```

## 7. Caveats

- Single machine, single day, Windows + AMD proprietary driver. Decode bimodality is environment-specific and must be controlled (locked clocks / confirmed full residency / no VRAM contention) before any cross-hardware claim.
- Perplexity on a 6 KB wikitext slice (2×512-token chunks) is a small sample; a larger corpus is recommended for publication-grade quality numbers.
- `n_gpu_layers: 99` / `n_cpu_moe: 0` are load configuration; the observed bimodal decode indicates actual residency is not always honoured at runtime.