# RAWRXD — KICKSTARTER CAMPAIGN PACKAGE (OFFLINE PREPARATION)

> **PROJECT_ID** = 1043353608
> **PROJECT_NAME** = RawrXD
> **PREPARED** = 2026-12-04 · **SOURCE OF TRUTH** = the RawrXD repository at `F:\rawrxd` (branch `integration/combined-2026-11-25`, 1,573 commits)
> **STATUS** = Offline campaign preparation only. **No Kickstarter account was accessed. Nothing was published or modified on Kickstarter. Cloudflare was not circumvented. No authentication was automated.**

---

## HOW TO READ THIS PACKAGE (evidence key)

Every technical claim in this package is tagged with one of five labels. This is deliberate: a Kickstarter audience rewards honesty, and the RawrXD repository itself contains a strong self-audit trail that we are honoring rather than hiding.

| Tag | Meaning |
|-----|---------|
| ✅ **RUNTIME-VERIFIED** | Backed by a measured receipt / acceptance test / reproduced run in the repo. |
| 🟡 **PARTIALLY CERTIFIED** | Implemented and runs, but a correctness, coverage, or performance gate is still open. |
| 🔵 **ACTIVE DEVELOPMENT** | Code exists and is being worked; not yet at a certifiable bar. |
| ⚪ **PLANNED** | Designed / scaffolded, not yet built to spec. |
| 💰 **FUNDING-DEPENDENT** | A deliverable this campaign would fund. No current repo evidence — must not be pre-claimed as done. |

> **Editor's note to the owner:** Do not delete the tags when pasting into Kickstarter. They are the campaign's credibility. If you want a shorter public page, keep the tags but collapse the receipt file paths into a "Technical appendix" link.

---

# 1. PROJECT TITLE AND SUBTITLE

**Title (≤ 60 chars):**
`RawrXD — The Independent Local AI Development Ecosystem`

**Subtitle (≤ 120 chars):**
`A native AI IDE, local inference engine and model-compression platform built to cut dependence on cloud infrastructure.`

**Alt title options (A/B test):**
- `RawrXD: Build AI Software Fully On Your Own Machine`
- `RawrXD — Local-First Agentic IDE & Inference Engine`
- `RawrXD: Your Models, Your GPU, Your Code. No Cloud.`

---

# 2. SHORT PROJECT DESCRIPTION (the "blurb", ≤ 135 chars)

`RawrXD is a local-first AI development ecosystem: a native IDE, a Vulkan/CPU inference engine, and model-compression tools that run entirely on your own hardware.`

**One-liner for social / pre-launch:**
`RawrXD = a native Windows IDE + a real local inference engine (Deep2) + model compression (REAP) — all running on your machine, not someone else's cloud. ✅ = measured in-repo, 🔵 = in active development.`

---

# 3. COMPLETE CAMPAIGN STORY (main body — copy-ready)

## The problem

AI-assisted software development today has a quiet dependency problem. The tools that write, review, and refactor your code increasingly assume a round-trip to a datacenter: your source, your prompts, and your proprietary context leave your machine and travel to hardware you don't control. For individuals, regulated teams, and anyone working offline or on sensitive code, that is a real cost — in privacy, in latency, in recurring subscription fees, and in lock-in to a single vendor's silicon and pricing.

RawrXD is an attempt to answer a simple question: **how much of the modern AI development loop can actually run on the hardware you already own?**

## What RawrXD is

RawrXD is a local-first AI development ecosystem assembled from three parts that are designed to work together:

- **RawrXD IDE** — a native Win32 development environment with a real editor, an integrated terminal, a native debugger, language-server support, and an agent panel. ✅ (shell, editor, ConPTY terminal, native debugger, and LSP client are runtime-verified in the repository's own audits)
- **Deep2** — a native inference engine that executes real transformer tokens on the GPU (Vulkan) and CPU. It is an execution engine, not a chat wrapper: it loads GGUF models, runs quantized GEMV/attention/MoE kernels, and samples tokens. ✅ real GPU token generation is demonstrated; 🟡 end-to-end correctness and speed are still being certified.
- **REAP** — a model-prune / re-serialize pipeline that makes large models smaller and, in an empty-context prefill case we measured, substantially faster to start. ✅ measured (−7.2% size, 2.56× empty-context prefill on our test rig).

Around these sit the resource-management and compression layers the project calls **Beaconism** (adaptive resource/alignment management), **REAPSELF** (self-contained compressed model packages), a **Vulkan backend** that avoids hard dependence on CUDA, an **agentic runtime** for local autonomous workflows, and **NVMe streaming** for running models larger than resident memory.

## Why this is hard (and why we're being honest about it)

We are not going to stand on a stage and claim RawrXD is a finished, faster-than-everything product. It isn't — not yet. The repository contains a blunt self-audit, and we would rather show you the receipts than a highlight reel.

Here is exactly where things stand, in our own measured numbers:

- Our cleanest controlled benchmark is a **REAP prune of GLM-4.7-Flash** run through the Vulkan backend on a Ryzen 9 9950X3D with an AMD Radeon AI PRO R9700 (32 GB) plus a Radeon RX 7800 XT (16 GB). REAP reduced the model from **18.12 GB to 16.82 GB (−7.19%)** and, with an empty context, **prefill throughput rose from ~430 to ~1,100 tokens/sec (2.56×)**. At 4K context depth the picture flips (prefill is attention-bound, ~0.73×), decode is essentially at parity, and perplexity rose ~8.3%. We are publishing all of that, including the parts that are not flattering, because the earlier "4× decode" number was a measurement artifact and we retract it. ✅ (receipt: `benchmarks/glm-4.7-flash-reap-20261125/results.json`)
- **Deep2 end-to-end is real but not yet fast or fully correct.** In our latest executor matrix Deep2 generates tokens on the R9700 (measured decode in the ~2.3–3.4 tok/s band in that run), but it currently issues ~106 GPU submits per token against a target of 1, and full-model numerical parity for mixture-of-experts and gated-delta architectures is still open. 🟡
- **Certification is explicitly held.** The project's own ledgers read `CERTIFIED=0`, `RELEASE=HELD`, `PROMOTE=0`. Throughput and a couple of architecture gates are marked BLOCKED. We are telling you this up front. ✅ (receipt: `evidence/gate_ledger.json`, `AUDIT_IDE_FULL_2026-11-25.md`)

So what are we actually asking you to fund? **The distance between "genuinely runs on your machine" and "genuinely fast, provably correct, and packaged for anyone to install."** That distance is real engineering, and it is the whole campaign.

## What your backing buys (the honest roadmap)

- Stabilize the Deep2 runtime and close the numerical-parity gaps across the model architectures we support. 💰
- Cut the per-token GPU submit count from ~106 toward 1 via fused command buffers and persistent resources — the single biggest lever on local tokens/sec. 💰
- Ship the REAP / REAPSELF compression toolchain as a self-contained, one-command package so a 20B-class model becomes practical on consumer GPUs. 💰
- Harden the IDE (reconnect the debugger-adapter layer, finish AI completion, session restore) and package it for clean install. 💰
- Broaden hardware coverage and publish a transparent, reproducible benchmark suite so anyone can verify our claims on their own rig. 💰

## Who it's for

- Developers and teams who cannot or will not send source code to a cloud API.
- Offline / air-gapped / field environments.
- Regulated industries (health, legal, finance, defense) that need local inference for code and documents.
- Hardware enthusiasts who want to actually use their Radeon/Intel/AMD GPU for AI without a CUDA tax.
- Anyone tired of subscription lock-in for a coding assistant.

## The promise

We will keep publishing measured receipts — the good and the bad — as RawrXD moves from "runs locally" to "runs locally and fast." Back this campaign if you want that work to happen in the open, on your hardware, on your terms.

---

# 4. FOUNDER AND DEVELOPMENT HISTORY

> **Owner action required:** Insert your real name, location, and a short bio. Do not fabricate a team. The repository's `AUTHORS` file is the upstream llama.cpp/ggml list and is **not** a RawrXD roster — do not present it as one.

**Development history (from the repository, verifiable):**
- The project is developed in the open in a single large repository: **1,573 commits** on integration branch `integration/combined-2026-11-25`. ✅
- The codebase spans **C++20 (~191k lines of source)**, **MASM64 x64 assembly (~16.5k lines)**, TypeScript/React (IDE + codegen), C, Python 3.11 (independent test oracles), and QuickJS. ✅ (source: `AUDIT_IDE_FULL_2026-11-25.md` §6, `AUDIT_v14.2.0_FACT_VS_FICTION.md`)
- The project maintains an unusually candid self-audit trail — multiple "fact vs fiction" and "brutal honest" reviews that document what is real, partial, or stubbed. We are carrying that honesty into this campaign rather than deleting it. ✅

**Founder statement template (fill in your own words):**
> "I started RawrXD because I wanted AI-assisted development that didn't require shipping my code to someone else's server. [Add: your background, why local-first matters to you, what you've personally built, and why you're ready to take it to backers.]"

---

# 5. TECHNICAL ARCHITECTURE EXPLANATION

**Three build targets** (✅ per `ARCHITECTURE.md`):
1. `RawrEngine` — console + HTTP (port 8080) inference host.
2. `rawrxd-monaco-gen` — React/Monaco IDE code-generation target.
3. `RawrXD-Win32IDE` — the native Win32 IDE.

**Data flow (local, end to end):**
`GGUF model file → Deep2 loader (quantized tensors) → Vulkan/CPU kernels (GEMV, attention, MoE) → sampler → token stream → IDE / agent panel / API`

**Key subsystems:**
- `src/deep2/` — inference engine, Vulkan shaders (`deep2_qgemv.comp`, batch/tiled prefill, MLA, GDN, MoE), quantized kernels, `NVMeStream.cpp`. ✅
- `src/win32app/` — ~142 translation units: editor, terminal, debugger, LSP, agent panel, renderer (D3D11 + D2D + DirectComposition). ✅
- `src/agentic/` — `AgenticEngine` + `deep2_agentic_loop.exe`: plan→act→observe loop with budget gates, cancellation, fail-closed parsing, write verify/rollback. 🟡 (loop runs; safety certification open)
- `src/reverse_engineering/` — ~70 files (RE / codec / assembly tooling). ✅
- **Vulkan backend** — GPU compute path with device-op counters that prove real offload; avoids exclusive CUDA dependence. ✅ (real GPU execution shown; coverage partial)

**Design principle:** local-first, zero-telemetry, GGUF-native. The engine executes on the user's machine; there is no mandatory cloud round-trip in the core inference path. ✅

---

# 6. RAWRXD IDE FEATURE OVERVIEW

**Runtime-verified ✅:**
- Native Win32 shell, command routing, message loop; GUI launch confirmed "alive after 8 s", terminal smoke PASS.
- RichEdit 50W editor: syntax highlighting (6 languages), multi-cursor, minimap, find/replace, ghost text, snippets.
- Integrated terminal: real **ConPTY** with pipe fallback (live smoke PASS).
- Native debugger: `Win32NativeDebugBackend` (DEBUG_ONLY_THIS_PROCESS, int3 breakpoints, trap-flag single-step, StackWalk64).
- LSP client: real JSON-RPC (clangd / pyright / tsserver) + embedded MASM LSP. (A `std::stoi` crash surface was patched, built, and passed 10/10 E2E.)
- Agent panel: real, wired.
- Ghost-text inline completion wired to local Ollama / GGUF / cloud.
- Rendering: D3D11 + Direct2D + DirectComposition.
- Security scanners: audit-log SHA-256 hash-chain, SAST/DAST/secrets/SBOM.
- Acceptance-verified: inline completion 14/14, problems panel 14/14.

**Partial / active development 🟡🔵:**
- AI code-completion popup is currently keyword-only (no model behind it yet). 🔵
- Debug-adapter (DAP) service layer is compiled but not yet instantiated (dead until reconnected). 🔵
- Full session save/restore is orphaned (not yet linked). 🔵
- Marketplace installer exists in source; no runtime receipt yet. 🔵
- HTTP `/api/tool` endpoint is a safe scaffold (inert). ⚪

**Planned ⚪:** enterprise layer (licensing, MFA, SIEM, data-residency controls), MCP, swarm/skill certification.

---

# 7. DEEP2 NATIVE INFERENCE CAPABILITIES

**What it is:** a genuine Vulkan/CPU transformer engine that loads GGUF models and executes real quantized kernels to produce tokens. ✅ (real GPU token generation demonstrated; `attnp0/full_model_receipt.json` shows `gpu_calls:273, cpu_calls:0, nonfinite_logits:0`)

**Verified ✅:**
- Real GPU token generation with zero CPU fallback in the captured run.
- Native quantized GPU coverage for Q4_K (bit-identical to reference in acceptance: 4,128,000 values), Q8_K packing byte-identical, K-quant dot parity PASS. ✅ (receipt: `acceptance/receipts/q4k.json`, 8/8)
- Q2_K / Q3_K native GPU with bounded parity (cosine 0.997 / 0.986). ✅

**Partially certified 🟡:**
- End-to-end throughput is low in the latest run (decode ~2.3–3.4 tok/s band) and the engine issues ~106 GPU submits/token vs a target of 1. 🟡
- Full-model numerical parity for MoE / gated-delta architectures is still open; Q6_K GPU is forced to FP32; Q8_K has no dedicated GPU dot kernel yet. 🟡
- End-to-end certification is explicitly **BLOCKED** in the ledger. 🟡

**Active development 🔵:** GPU MoE router, Q8_K GPU dot kernel, Q6_K GPU path, fused command buffers / batching.

**Do not claim:** a specific universal tokens/sec number, universal model support, or "faster than llama.cpp." Our only apples-to-apples numbers use llama.cpp's Vulkan backend as the runtime for the REAP comparison (§11).

---

# 8. REAP MODEL-COMPRESSION CAPABILITIES

**What it is:** a prune / re-serialize pipeline that reduces model size and can improve empty-context prefill. ✅

**Measured (receipt: `benchmarks/glm-4.7-flash-reap-20261125/results.json`, llama.cpp b12721 Vulkan, Ryzen 9 9950X3D + R9700 32GB + RX 7800 XT 16GB, median of 3):**
- Size: **18.123 GB → 16.821 GB (−7.19%)**.
- Empty-context prefill (512 tok): **430.4 → 1100.1 t/s (2.56×)**.
- 4K-depth prefill: 574.1 → 419.7 t/s (0.73×, attention-bound).
- Decode fully-resident: ~147 → ~139 t/s (parity).
- Decode host-spill: ~11.5 t/s (both).
- Perplexity (wikitext-2): 4.5981 → 4.9782 (+8.26%).

**Honest retraction (publish this):** an earlier "REAP 4× decode" figure was a measurement artifact. Decode is bimodal; **no model-attributable decode speedup is claimed.** ✅

**Partially certified 🟡:** runtime injection receipt `_reap_runtime_receipt.json` is `status:PASS` (1 token, gptoss 20B, physical stream expert reduce) but `calibration_status:NOT_RUN`, `export_status:NOT_RUN`, selection policy `BUDGET_UNIFORM_UNCERTIFIED`.

---

# 9. REAPSELF STANDALONE PACKAGE CAPABILITIES

**What it is (planned/partial):** self-contained compressed model packages — a REAP-compressed model bundled so it can be executed standalone. 🟡→💰

**Current status (honest):** the repository's own closure status states **"GGUF done; standalone PENDING."** (receipt: `evidence/DEEP2_EXECUTOR_CLOSURE_STATUS_2026-12-02.md`). The GGUF path works; the fully self-contained standalone REAPSELF package is **funding-dependent** and not yet delivered. 💰

**Do not claim:** that REAPSELF standalone execution is complete. It is a campaign deliverable.

---

# 10. BEACONISM RESOURCE-MANAGEMENT ARCHITECTURE

**What it is:** the project's adaptive resource / alignment-management concept — described in the repo as a synchronization "beacon" (pilot signal / watermark) that aligns audio and text streams on a shared grid, alongside a "Quantum Beaconism" fusion backend for multi-engine feature alignment. 🟡 (design + partial implementation)

**Honest status:** this is best classified **active development / partially certified**. The conceptual architecture is documented (`docs/REVERSE_ENGINEERING_SOURCE_DIGESTION_AND_ALIGNMENT.md`, `docs/SCAFFOLD_MASM_CONVERSION_MAP.md`); a certifiable end-to-end resource-management result is not yet in the receipts. 🔵

**Do not claim:** a measured resource-savings number for Beaconism. None is verified.

---

# 11. VERIFIED PERFORMANCE BENCHMARK TABLES

> Only measured, receipt-backed numbers appear here. Fabricated/void receipts are excluded (see the "Excluded claims" note at the end of this section).

### Table 11a — REAP prune of GLM-4.7-Flash (Vulkan, dual-GPU) ✅
| Metric | Original | REAP | Delta |
|---|---|---|---|
| Model size | 18.123 GB | 16.821 GB | **−7.19%** |
| Prefill, empty ctx (512 tok) | 430.4 t/s | 1100.1 t/s | **2.56×** |
| Prefill, 4K depth | 574.1 t/s | 419.7 t/s | 0.73× |
| Decode, fully resident | ~147 t/s | ~139 t/s | parity |
| Decode, host-spill | ~11.5 t/s | ~11.5 t/s | parity |
| Perplexity (wikitext-2) | 4.5981 | 4.9782 | +8.26% |

*Runtime: llama.cpp b12721 (Vulkan, KHR_coopmat) · HW: Ryzen 9 9950X3D, Radeon AI PRO R9700 32GB + RX 7800 XT 16GB, 61.6 GiB RAM · Source: `benchmarks/glm-4.7-flash-reap-20261125/results.json`.*

### Table 11b — Deep2 native inference (latest executor matrix) 🟡
| Metric | Value | Note |
|---|---|---|
| Decode throughput (gemma3-1b-Q2_K, R9700) | ~2.317–3.383 tok/s | latest run |
| GPU submits per token | ~106 | target = 1 |
| End-to-end certification | BLOCKED | numerical parity open |
| Non-finite logits (captured run) | 0 | `attnp0/full_model_receipt.json` |

*Source: `evidence/DEEP2_EXECUTOR_CLOSURE_STATUS_2026-12-02.md`.*

### Table 11c — Acceptance receipts (2026-11-30, MSVC 14.44 + Ninja Release) ✅
| Suite | Result |
|---|---|
| backend | 7/7 PASS |
| q4k (incl. independent Python scalar oracle vs C++ oracle, abs diff 1.44e-08) | 8/8 PASS |
| colibri | 2/2 PASS |

*Source: `acceptance/receipts/*.json`.*

### Table 11d — NVMe beyond-resident streaming (partial probe) 🟡
| Metric | Value |
|---|---|
| Actual max streamed | gptoss20b.gguf, 12.846 GiB (largest zone 23.785 GiB) |
| Observed peak resident | 0.216 GiB |
| Context | 131,072 |
| Estimated one-addition ceiling | ~7,386 GiB (design estimate, not a full run) |

*Source: `256/max_streamable_benchmark_20260419_013329.json`. Treat the TB-scale ceiling as a design estimate, not a certified run.*

### Table 11e — Weight-residency cache (B011 vs B010) 🟡
| Metric | Value |
|---|---|
| Wall-time reduction (decode 1–32) | 2.27–5.63% |
| Cache hit rate | 79.96% |
| Bytes reduction | 77.6% |
| Status | COMPLETED_PARTIAL (64/128/256 excluded) |

*Source: `B012/performance/b012_crossover.json`.*

> **Excluded claims (do NOT cite — found to be fabricated, void, or non-measured):** the "DeepSeek 671B 285–327 TPS / 0.17 s load" JSON (physically impossible; gate G07 is BLOCKED with no 671B model on disk); the "Sovereign 180 vs Ollama 140 tok/s" summary (illustrative, contradicted by real ~4.5 TPS); the July "245 TPS all_passed" certificate (declared stale/void by the 2026-11 audits); `00-FINAL_DELIVERY_SUMMARY.md` (stamped VOID). We are deliberately not using these.

---

# 12. COMPETITIVE POSITIONING (measured claims only)

| Dimension | RawrXD position | Evidence status |
|---|---|---|
| Runs locally, no mandatory cloud | Core inference is local-first, zero-telemetry | ✅ design + runtime |
| Native Windows IDE + engine + compression in one ecosystem | IDE + Deep2 + REAP are distinct, integrated parts | ✅ |
| GPU without exclusive CUDA | Vulkan backend executes real GPU kernels | ✅ (coverage partial) |
| Model compression with published, reproducible numbers | REAP prune measured openly, including regressions | ✅ |
| Raw engine-vs-Ollama / Cursor / VS Code speed | **No verified head-to-head receipt** | ⚪ do not claim |

**Honest positioning statement (recommended public wording):**
> "We are not claiming RawrXD is faster than Ollama, llama.cpp, Cursor, or VS Code — we don't have a verified head-to-head receipt for that yet. What we can show is a real local engine, a real native IDE, and a real compression pipeline with published numbers, including the unflattering ones. The campaign funds the work to make the comparison possible."

---

# 13. CURRENT DEVELOPMENT STATUS

- **Certification:** `CERTIFIED=0`, `RELEASE=HELD`, `PROMOTE=0`. ✅ (ledgers)
- **Gates:** PASS — G01 freeze, G02 cross-device transfer, G03 device budgets, G04 concurrent residency, G05 native quant coverage. PARTIAL — G06 cross-arch, G08 numerical, G10 continuous generation. BLOCKED — G07 (no 671B model), G15 (~4.5 TPS vs 150 target), G16 (Qt ABI). OPEN — G09, G11–G14, G17–G20. ✅ (`evidence/gate_ledger.json`)
- **Honest self-rating:** the core (GGUF load → quant → transformer → sample; Win32 IDE shell; MASM64 kernels; Deep2 GPU execution) is genuine; performance, numerical correctness, agentic certification, and enterprise/security layers are not done. ✅ (multiple audit docs)
- **What the audits refute:** the most current IDE audit actually *retracts* four earlier "critical" claims (an MLA bug, an un-gated popen, menu auto-approve, and an agent-panel stub), concluding the product is "real and substantially safer than the prior audit stated." ✅ (`AUDIT_IDE_FULL_2026-11-25.md`)

---

# 14. REMAINING ENGINEERING MILESTONES

1. Close Deep2 numerical parity across MoE / GDN architectures (10/23 archs currently fail a single forward). 💰
2. Reduce GPU submits/token from ~106 → 1 (fused command buffers, persistent resources). 💰
3. Add Q8_K GPU dot kernel; enable Q6_K GPU (remove FP32 forcing). 💰
4. Finish GPU MoE router. 💰
5. Reconnect DAP debugger layer; finish AI completion; link session restore. 💰
6. Package REAPSELF standalone (currently "GGUF done; standalone PENDING"). 💰
7. Certification pass to move G15/G16/G17–G20 from BLOCKED/OPEN to PASS. 💰
8. Publish a reproducible public benchmark suite. 💰

---

# 15. PROPOSED FUNDING GOAL AND ITEMIZED BUDGET

> **Illustrative figures — not confirmed financial requirements. Owner must approve final goal and budget.**

**Proposed base goal:** **$25,000** (core runtime stabilization + first distribution).

**Illustrative itemized allocation of the $25k base:**
| Category | % | Amount | Purpose |
|---|---|---|---|
| Engineering time (runtime/parity) | 55% | $13,750 | Close Deep2 parity + submit-count reduction |
| Build/CI & release infrastructure | 15% | $3,750 | Reproducible builds, benchmark harness |
| Documentation & QA | 10% | $2,500 | Install guides, test coverage |
| Compression toolchain (REAP/REAPSELF) | 10% | $2,500 | Standalone packaging |
| Platform & payment fees + contingency | 10% | $2,500 | Kickstarter/payment fees, buffer |

---

# 16. FUNDING STRETCH GOALS

| Milestone | Objective |
|---|---|
| $50,000 | Expanded hardware compatibility + performance engineering |
| $100,000 | Production IDE + REAP ecosystem release |
| $250,000 | Expanded architecture coverage, testing, documentation |
| $500,000 | Dedicated engineering infrastructure + accelerated development |

*(Illustrative; owner to confirm.)*

---

# 17. DIGITAL REWARD TIERS

> All rewards are **digital** (no physical fulfillment). Owner must confirm final commitments. Delivery dates are **estimates**.

| Tier | Price (est.) | Reward | Est. delivery |
|---|---|---|---|
| Supporter | $10 | Name in backer credits + early build access | +2 months |
| Local Pioneer | $25 | Supporter + full RawrXD IDE beta + REAP toolchain beta | +3 months |
| Power User | $60 | Pioneer + REAPSELF standalone pack + priority build channel | +4 months |
| Team Local | $150 | 5 seats, local-first deployment guide, benchmark suite | +5 months |
| Sovereign | $500 | Everything + architecture review call + input on roadmap | +6 months |

**Note:** "beta", "early access", and delivery windows are **estimates contingent on funding and engineering progress** — not guarantees.

---

# 18. ESTIMATED REWARD DELIVERY SCHEDULE

| Phase | Target (post-funding) | Deliverable |
|---|---|---|
| P0 | Month 1–2 | Backer credits, download access to current build |
| P1 | Month 3 | IDE beta + REAP beta |
| P2 | Month 4 | REAPSELF standalone pack |
| P3 | Month 5 | Team deployment guide + benchmark suite |
| P4 | Month 6 | Sovereign calls + roadmap input |

*All dates are estimates and depend on the engineering milestones in §14 being met.*

---

# 19. RISKS AND CHALLENGES

1. **Performance gap (HIGH):** best measured end-to-end is far below the project's own 150 tok/s gate; G15 BLOCKED. Closing it is the central risk.
2. **Numerical correctness (HIGH):** 10/23 architectures fail a single forward; no full-model parity for MoE/GDN yet.
3. **Per-token overhead (HIGH):** ~106 GPU submits/token must drop toward 1.
4. **Build integrity (MED/HIGH):** CMake `EXISTS()` guards and split build lists can silently drop targets; tests off by default.
5. **Integration gaps (MED):** DAP dead, AI completion keyword-only, session restore orphaned, enterprise layer absent.
6. **Scope risk (MED):** the ecosystem is broad (IDE + engine + compression + agentic + resource mgmt); focus is required to ship.
7. **Single-maintainer / key-person risk (MED):** owner to address honestly.
8. **Hardware coverage (MED):** verified primarily on AMD R9700 + RX 7800 XT; broader GPU coverage is unproven.

*This candor is intentional: backers should fund the plan with eyes open.*

---

# 20. FREQUENTLY ASKED QUESTIONS

**Q: Is RawrXD finished?**
A: No. The core runs locally and is genuine, but performance, numerical parity, and certification are still in progress. The repo says `CERTIFIED=0 / RELEASE=HELD` and we're not hiding that.

**Q: How fast is it today?**
A: In our latest run Deep2 decoded in the ~2.3–3.4 tok/s band on an R9700, with ~106 GPU submits/token. The REAP compression path is much faster at empty-context prefill (2.56×). We publish all numbers, good and bad.

**Q: Does it require CUDA?**
A: No — there is a Vulkan backend that executes real GPU kernels. Coverage is still partial.

**Q: Which GPUs are verified?**
A: AMD Radeon AI PRO R9700 (32 GB) and RX 7800 XT (16 GB) are our primary verified hardware. Broader coverage is a funded milestone.

**Q: What models can it run?**
A: GGUF models. Verified quantized paths include Q4_K, Q8_K packing, Q2_K/Q3_K (bounded parity). Some architectures (MoE/GDN) still need parity work.

**Q: Is my code/data sent to the cloud?**
A: The core inference path is local-first and zero-telemetry. Optional cloud completion is separate and not required.

**Q: When do backers get rewards?**
A: Estimated 2–6 months post-funding, contingent on the engineering milestones. Dates are estimates, not guarantees.

**Q: Why should I trust the numbers?**
A: Because they come with receipts in a public repo, and we published the ones that make us look bad (e.g., the retracted "4× decode").

---

# 21. CAMPAIGN VIDEO SCRIPT (~90–120 seconds)

**[0:00–0:10] Hook — screen of code on screen, then a "cloud" icon with a red slash.**
Narration: "What if your AI coding tool didn't need the cloud?"

**[0:10–0:30] The problem.**
"Your source code, your prompts, your proprietary context — most AI dev tools send them to a datacenter. RawrXD runs the loop on your machine."

**[0:30–0:55] What it is — show IDE, terminal, debugger, agent panel.**
"A native Windows IDE. A real local inference engine — Deep2 — that runs GGUF models on your GPU with Vulkan. And REAP, which shrinks a 20-billion-parameter model and, in our measured test, more than doubled empty-context prefill speed."

**[0:55–1:15] Honesty beat — show the actual benchmark table.**
"We're not going to fake the numbers. Here's the real receipt — including the regression. Deep2 is real but not yet fast; that's exactly what this campaign funds."

**[1:15–1:35] The ask.**
"Back RawrXD to make local AI development fast, provably correct, and installable by anyone. Your hardware. Your code. Your terms."

**[1:35–1:45] Close — logo + 'Back us on Kickstarter.'**

*On-screen text must include the evidence tags (✅/🟡) when showing any number.*

---

# 22. CAMPAIGN IMAGE AND DEMONSTRATION STORYBOARD

1. **Hero image:** IDE screenshot (editor + terminal + agent panel) with a "100% local" badge and a small ✅ "measured in-repo" caption.
2. **Architecture diagram:** GGUF → Deep2 (Vulkan/CPU) → tokens → IDE, with a "no cloud round-trip" arrow.
3. **REAP benchmark card:** the Table 11a numbers, with the retracted "4× decode" struck through (builds trust).
4. **Dual-GPU rig photo:** R9700 + RX 7800 XT with the model-size before/after bar (18.12 → 16.82 GB).
5. **Compression visual:** a large "model block" shrinking, labeled −7.19% ✅.
6. **Roadmap graphic:** the §14 milestones as a horizontal timeline, tagged 💰.
7. **Honesty panel:** a screenshot of the repo's own `CERTIFIED=0 / RELEASE=HELD` ledger with the caption "We show you the receipts."
8. **Reward tier cards:** the five digital tiers from §17.

*Every image containing a performance number must carry its evidence tag and a footnote to the receipt file.*

---

# 23. LAUNCH ANNOUNCEMENT

**Title:** RawrXD is live on Kickstarter — local-first AI development, with the receipts.

**Body:**
> Today we're launching RawrXD on Kickstarter: a native Windows AI IDE, a real local inference engine (Deep2), and a model-compression pipeline (REAP) that runs on your own hardware.
>
> We're doing something unusual for a tech campaign: we're publishing our measured numbers, including the ones that aren't flattering. Our REAP prune of a 20B-class model is 7.2% smaller and 2.56× faster at empty-context prefill — and we're retracting an earlier decode claim that turned out to be a measurement artifact. Our engine is real but not yet fast; that's what your backing funds.
>
> If you want AI-assisted development that doesn't ship your code to the cloud, back us. Your hardware. Your code. Your terms.
>
> [Link]

---

# 24. BACKER UPDATE TEMPLATES

**Update 1 — Launch week:**
> Thank you for backing RawrXD. Here's exactly what your support funds next: [link to §14 milestones]. Next update in two weeks with a build status report.

**Update 2 — Engineering progress:**
> This period we [closed X parity tests / reduced submits per token from A to B / shipped REAP beta]. Receipts: [link]. Honest status: [what's still blocked].

**Update 3 — Beta release:**
> The RawrXD IDE beta + REAP beta are out for backers. Known issues: [list]. Next: REAPSELF standalone.

**Update 4 — Milestone / stretch:**
> We hit [stretch goal]. Here's what it unlocks and the revised timeline. Any delays explained plainly.

**Update 5 — Delivery:**
> [Tier] rewards are delivered. Download: [link]. Thank you — and keep the receipts coming.

---

# 25. COMPLETE KICKSTARTER FIELD-BY-FIELD SUBMISSION CHECKLIST

> Owner completes the account-specific / binding fields. Everything else is ready to paste from this package.

**Project basics**
- [ ] Project name → `RawrXD — The Independent Local AI Development Ecosystem` (§1)
- [ ] Subtitle → §1
- [ ] Category → Software / Developer Tools (owner to select exact Kickstarter category)
- [ ] Short description / blurb → §2

**Story page**
- [ ] Main story → §3 (paste, keep evidence tags)
- [ ] Founder/bio → §4 (owner fills real identity)
- [ ] Architecture → §5
- [ ] IDE features → §6
- [ ] Deep2 → §7 · REAP → §8 · REAPSELF → §9 · Beaconism → §10
- [ ] Benchmark tables → §11
- [ ] Competitive positioning → §12
- [ ] Current status → §13 · Remaining milestones → §14
- [ ] Risks → §19 · FAQ → §20

**Funding & rewards**
- [ ] Funding goal → §15 (owner approves final number)
- [ ] Stretch goals → §16
- [ ] Reward tiers → §17 (owner confirms commitments)
- [ ] Delivery schedule → §18 (owner confirms dates)

**Media**
- [ ] Campaign video → §21 (owner records)
- [ ] Images / storyboard → §22 (owner produces)

**Launch**
- [ ] Launch announcement → §23
- [ ] Backer update templates → §24

**Owner-only / manual (do NOT automate)**
- [ ] Kickstarter account authentication (owner)
- [ ] Identity verification (owner)
- [ ] Banking / payment details (owner)
- [ ] Final funding goal approval (owner)
- [ ] Final reward commitments approval (owner)
- [ ] Legal review of any claims (owner)
- [ ] Press "Launch" / publish (owner)

---

## APPENDIX — EVIDENCE TAGS SUMMARY (for the owner)

- **✅ Runtime-verified:** GGUF load→quant→transformer→sample; AVX2/AVX-512 + MASM64 kernels; Win32 IDE shell + ConPTY terminal + native debugger + LSP; Deep2 real GPU token generation (correctness gated); REAP prune (−7.2% size, 2.56× empty-ctx prefill, +8.3% PPL) on R9700; Q4_K/Q8_K/quant parity acceptance (8/8); dual-GPU R9700 + RX 7800 XT rig.
- **🟡 Partially certified:** Deep2 end-to-end (parity BLOCKED, ~2.3–3.4 tok/s, ~106 submits/token); NVMe beyond-resident streaming (estimated TB-scale ceiling); REAP runtime injection (calibration/export NOT_RUN); Beaconism (design + partial).
- **🔵 Active development:** GPU MoE router, Q8_K GPU dot, Q6_K GPU, fused command buffers, marketplace, session restore, AI completion popup.
- **⚪ Planned:** DAP service, enterprise layer (license/MFA/SIEM/residency), rate limiting, MCP, swarm/skill certification, 671B path.
- **💰 Funding-dependent (no repo evidence — do not pre-claim):** 3000 tok/s, "4–8× vs Ollama", Cursor/VS Code/Continue comparisons, REAPSELF standalone completion.
- **🚫 Excluded (fabricated/void — never cite):** DeepSeek 671B 285–327 TPS JSON; "Sovereign 180 vs Ollama 140 tok/s"; July 245-TPS certificate; `00-FINAL_DELIVERY_SUMMARY.md`.

---

*End of package. Prepared offline from the RawrXD repository. No Kickstarter access, authentication, or publication was performed. Legal identity, banking, final funding approval, reward commitments, and publication remain with the owner.*