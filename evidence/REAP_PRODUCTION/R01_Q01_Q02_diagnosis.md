# R01 / Q01 / Q02 — EXIT-1 DIAGNOSIS + QUANTIZATION CAPABILITY AUDIT

Checkpoint: `ee7666ea10` · Date: 2026-12-04 · HW: R9700 + RX 7800 XT

## R01 — Generate-stream exit -1: first divergent boundary

### Method
Compared four matched paths (same model `llama3.2-3b-Q2_K.gguf`, 32 tokens):
1. Original GGUF native GPU (native greedy ON) — **PASS** (T03, 824-line clean shutdown).
2. Original GGUF native-disabled GPU (`RAWRXD_DISABLE_NATIVE_GREEDY=1`) — **INTERMITTENT FAIL**.
3. REAPSELF standalone CPU — **FAIL** (exit -1 at `CALL_GENERATE_STREAM`).
4. REAPSELF standalone GPU — **FAIL** (exit -1 at generate-stream).

### Findings
- **The exit -1 is INTERMITTENT, not deterministic.** Path 2 failed twice (exit -1) and then **passed (exit 0)** on a later identical run. A deterministic logic bug would not flip.
- **The `tensor 'token_embd.weight' already registered` warning is BENIGN** — it appears in the PASSING T01 and T03 runs too. It is not the cause.
- **Divergence:** passing runs end with a clean shutdown sequence (`[ElasticResidencyManager] Shutdown complete` → `[ResidencyManager] Shutdown complete`). Failing runs terminate abruptly mid-write with **no shutdown**, at entry to the **legacy (non-native) full-logit generation path** (T02) or at `CALL_GENERATE_STREAM` (REAPSELF).
- **No WER `Application Error` event was produced by today's exit -1 runs** → today's -1 is a clean early-return/abort, not a caught access violation.
- **Historical WER records (2026-12-03) confirm real GPU-path crashes:**
  - `deep2_production_greedy.exe` — `0xc0000005` (access violation) at fault offset `0x45230`.
  - `deep2_argmax_fixtures.exe` — `0xc0000005` in **`amdvlk64.dll`** (AMD Vulkan driver) at offset `0x15d653`.

### Conclusion (exact, reproducible blocker)
The native summary path (T03) is stable. The **legacy full-logit / generate-stream path is defective and intermittent**, consistent with a **timing/race-class fault** in the GPU generation/residency entry (the historical AVs are in both the exe and the AMD Vulkan driver). This is **not** a single deterministic root cause shared by all four paths; it is at minimum two surfaces: (a) the non-native full-logit generation entry, and (b) the REAPSELF package-direct generate-stream entry. A definitive single-frame fix requires a debugger (cdb/WinDbg not installed on this host); WER offsets above are the concrete next lead.

## Q01 — Physical quantization capability audit (authoritative)

`rawr-reap capabilities` on dense TinyLlama 1.1B (Q4_K_M):
```
transformable=false  physical_transformable=false  virtual_transformable=false
streaming_supported=false  gpu_executable=false  numerical_parity_pass=false
quality_certified=false  production_certified=false
compression_layout="unsupported"
compression_reason="checkpoint has no supported expert tensors"
reason="architecture_runtime_not_supported:llama"
```
`rawr-reap plan --size 400MB`:
```
fits_unmodified=false  pruning_candidate=false
selection="NOT_PRUNABLE_DENSE_EXCEEDS_TARGET"  writable_output=false
```
`rawr-reap budget --q4k-to-q2k` on dense model:
```
BUDGET_INSPECTION_FAILED: checkpoint has no supported expert tensors
```

### What the CLI actually does
| Command | Physical size reduction? | Scope |
|---|---|---|
| `wrap` | No (metadata ROM) | any |
| `selfcontained` | No (**lossless** packing) | any |
| `reap` / `budget` / `auto` | **Yes — expert pruning only** | **MoE only** |
| dense mixed-precision requant | **NOT IMPLEMENTED** | — |

### Definitive Q01 conclusion
RawrXD's canonical REAP pipeline currently provides **physical size reduction only via MoE expert pruning**. It has **no dense-tensor mixed-precision requantization encoder**. REAPSELF is **lossless packaging, not quantization**. Therefore the "new adaptive quantization" coverage is genuinely **0%** — not because it was skipped, but because the canonical encoder does not yet exist. This is the single most important missing functionality for the production campaign.

## Q02 — Storage-aware planning
Drives: C 497.9 GB free · D 220.6 · E 507.2 · F **73.6** · G 106.8.
- Small models (≤3 GB) may stage on F:.
- Large models (GLM-4.7 16.9 GB, Nemotron 20–24 GB, GPT-OSS 60 GB, Kimi/DeepSeek/MiniMax 40–46 GB × shards) **must** stage on E: (507 GB) or G:.
- Source models never overwritten; bounded positional reads; no full-model mmap.

## Q03 — Small-model quantization wave — **BLOCKED by Q01**
Cannot produce new quantized weights with the canonical tool because `physical_transformable=false` for dense models. Implementing a dense mixed-precision requantization encoder (reusing the existing Q4_K/Q2_K GEMV **decoders** + adding **encoders** + tensor traits) is the required next engineering task. Not fabricated; not worked around with a parallel system.