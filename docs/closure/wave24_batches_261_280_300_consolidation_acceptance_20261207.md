# Wave 24 — batches 261–280: source consolidation and runtime acceptance

Production checkpoint `2827d86298c7b6a283bb3f3e9da2e726eb472249`. Ten primary plus ten kicker batches of 15 canonical actions, five ledgers per batch with three actions each. 300 distinct IDs within this rotation across all 31 master families. All 465 IDs were already scheduled in prior rotations. This document is not 300 new requirements or completed features.

## Actual implementation checkpoint

- PR #242 commit `000534c8a1fb665fde894527b28314c27297856d`: transplant only ReleaseTensorLease and ValidateLease from #200, preserve newer placement/readiness/bulk eviction fixes, reject validation during shutdown. Correct passive-mode behavioral fixture (AcquireTensor refuses that mode), add four lease assertions, register native CTest target with 40-second timeout and FREETOKEN_MICROZONE=0. Initial branch-head guard stopped the write; refreshed to `d8758996265d6f998f492bd10f003c94adae188f` and preserved new test hunks. No force push. Native compilation and execution unverified. Shared-generation lease tokens do not establish exactly-once consumer identity; shutdown draining and independent dispatch IDs remain open.
- #237 external VRAM and #245 mapped RAM accounting need real allocation-owner wiring and consolidation; #198 legacy caller migration; #226 concurrent regression. Do not equate source checks with physical GPU ownership.
- #248 hybrid witness, #213 scored MoE, #223/#228 prompt lifecycle, #250/#251 independent parity captures and #218 ref-drift diagnostics: review overlap and integrate without losing newer fixes; actual recurrent/attention/expert kernels and numerical parity remain separate requirements.
- Original launcher #190/#230/#231/#235/#239/#240: consolidate actual entrypoint, native GUI and receipt behavior, execute on interactive Windows with clean source and native binary. Static checks cannot demonstrate GUI execution.
- #206 REAPSELF actual GPU entropy exactness and zero-copy consumption; #215/#221/#222 release evidence and integrated build/test. No release promotion from queued CI or mergeability.

## Allocation

- REAP / REAPSELF: 48 actions
- Deep2 / native compute: 51 actions
- Beaconism / residency: 51 actions
- Original architecture / runtime: 51 actions
- Expanded IDE / tools: 51 actions
- Production release / services: 48 actions

For each item audit active source and shipping call sites; implement missing behavior; execute positive/negative regressions; record actual outputs and exact SHA; obtain applicable real model, physical device, GUI and installation evidence. Mark FAIL/BLOCKED where appropriate. No checkbox is checked by document creation. Prioritize integration and first failing tests. Authoritative [465-target master](./31_batch_465_target_ledger_20261207.md), [36-subsystem definition](./36_subsystem_backend_definition_of_done_20261207.md), [Beaconism/backend matrix](./complete_ide_subsystem_and_backend_exit_matrix_20261207.md).

## Batch 261 — Primary (15 actions)

### REAP / REAPSELF — REAPSELF

- [ ] **01.01** Prove package-only reconstruction with original GGUF absent — actual implementation, regression and applicable runtime evidence.
- [ ] **01.02** Confirm RAW and ZERO codec byte parity — actual implementation, regression and applicable runtime evidence.
- [ ] **01.03** Confirm CONSTANT and REPEAT codec byte parity — actual implementation, regression and applicable runtime evidence.

### Deep2 / native compute — Deep2

- [ ] **02.01** Capture CPU reference prefill logits — actual implementation, regression and applicable runtime evidence.
- [ ] **02.02** Capture native prefill logits — actual implementation, regression and applicable runtime evidence.
- [ ] **02.03** Report first-divergent token/op — actual implementation, regression and applicable runtime evidence.

### Beaconism / residency — Beaconism

- [ ] **03.01** Enforce generation-qualified admission/release — actual implementation, regression and applicable runtime evidence.
- [ ] **03.02** Reject stale/double lease release — actual implementation, regression and applicable runtime evidence.
- [ ] **03.03** Coalesce same-tensor concurrent acquisitions — actual implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Original Architecture

- [ ] **04.01** Use actual immutable file-backed tensor bytes — actual implementation, regression and applicable runtime evidence.
- [ ] **04.02** Enforce transactional patch publication — actual implementation, regression and applicable runtime evidence.
- [ ] **04.03** Reconstruct base before patch reapply — actual implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — Expanded IDE

- [ ] **05.01** Preserve dirty-state across failed save — actual implementation, regression and applicable runtime evidence.
- [ ] **05.02** Restore active tab selection on load failure — actual implementation, regression and applicable runtime evidence.
- [ ] **05.03** Validate all tab identity boundaries — actual implementation, regression and applicable runtime evidence.

## Batch 262 — Primary (15 actions)

### Deep2 / native compute — SSM/Mamba Kernels

- [ ] **08.01** Discover SSM architecture in model metadata — actual implementation, regression and applicable runtime evidence.
- [ ] **08.02** Map input projection tensor shapes — actual implementation, regression and applicable runtime evidence.
- [ ] **08.03** Implement depthwise causal conv1d — actual implementation, regression and applicable runtime evidence.

### Beaconism / residency — Dual GPU Placement

- [ ] **11.01** Record exact physical GPU identities — actual implementation, regression and applicable runtime evidence.
- [ ] **11.02** Assign layers by available VRAM — actual implementation, regression and applicable runtime evidence.
- [ ] **11.03** Enforce per-device residency limits — actual implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Tokenizer & Streaming

- [ ] **14.01** Parse tokenizer metadata safely — actual implementation, regression and applicable runtime evidence.
- [ ] **14.02** Validate vocabulary size — actual implementation, regression and applicable runtime evidence.
- [ ] **14.03** Preserve architecture special tokens — actual implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — Debug Adapter

- [ ] **19.01** Launch debug adapter process — actual implementation, regression and applicable runtime evidence.
- [ ] **19.02** Attach when advertised — actual implementation, regression and applicable runtime evidence.
- [ ] **19.03** Set and clear breakpoints — actual implementation, regression and applicable runtime evidence.

### Production release / services — Production Release

- [ ] **06.01** Parse-check release verification scripts — actual implementation, regression and applicable runtime evidence.
- [ ] **06.02** Reject certification without source SHA — actual implementation, regression and applicable runtime evidence.
- [ ] **06.03** Verify receipt-to-source identity — actual implementation, regression and applicable runtime evidence.

## Batch 263 — Primary (15 actions)

### REAP / REAPSELF — GPU Entropy Decoder

- [ ] **10.01** Freeze CPU range-coder golden vectors — actual implementation, regression and applicable runtime evidence.
- [ ] **10.02** Validate Fenwick update arithmetic — actual implementation, regression and applicable runtime evidence.
- [ ] **10.03** Match Fenwick rescale threshold — actual implementation, regression and applicable runtime evidence.

### Beaconism / residency — KV Cache & Sessions

- [ ] **13.01** Reset KV metadata on new request — actual implementation, regression and applicable runtime evidence.
- [ ] **13.02** Reject overflow at max position — actual implementation, regression and applicable runtime evidence.
- [ ] **13.03** Isolate concurrent session KV — actual implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Universal Emulator

- [ ] **25.01** Define supported emulated targets — actual implementation, regression and applicable runtime evidence.
- [ ] **25.02** Load canonical emulator implementation — actual implementation, regression and applicable runtime evidence.
- [ ] **25.03** Implement memory address model — actual implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — Integrated Terminal

- [ ] **20.01** Create native child process — actual implementation, regression and applicable runtime evidence.
- [ ] **20.02** Apply requested cwd — actual implementation, regression and applicable runtime evidence.
- [ ] **20.03** Inject environment block — actual implementation, regression and applicable runtime evidence.

### Production release / services — CI, Stubs & Packaging

- [ ] **30.01** Record branch head SHA — actual implementation, regression and applicable runtime evidence.
- [ ] **30.02** Deduplicate redundant CI triggers — actual implementation, regression and applicable runtime evidence.
- [ ] **30.03** Compile clean Win32 Release — actual implementation, regression and applicable runtime evidence.

## Batch 264 — Primary (15 actions)

### REAP / REAPSELF — Canonical Model Loader

- [ ] **26.01** Select GGUF path — actual implementation, regression and applicable runtime evidence.
- [ ] **26.02** Enumerate GGUF shards — actual implementation, regression and applicable runtime evidence.
- [ ] **26.03** Select REAP package — actual implementation, regression and applicable runtime evidence.

### Deep2 / native compute — Native MoE Stability

- [ ] **09.01** Validate expert count and active-expert metadata — actual implementation, regression and applicable runtime evidence.
- [ ] **09.02** Compare router top-k indices — actual implementation, regression and applicable runtime evidence.
- [ ] **09.03** Verify expert weight quantization — actual implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Configuration & Crypto

- [ ] **29.01** Define config schema/version — actual implementation, regression and applicable runtime evidence.
- [ ] **29.02** Load persisted settings — actual implementation, regression and applicable runtime evidence.
- [ ] **29.03** Apply environment overrides — actual implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — Agentic Runtime

- [ ] **18.01** Validate tool schema — actual implementation, regression and applicable runtime evidence.
- [ ] **18.02** Check tool permission policy — actual implementation, regression and applicable runtime evidence.
- [ ] **18.03** Bind authorized model endpoint — actual implementation, regression and applicable runtime evidence.

### Production release / services — Performance, Soak & Certification

- [ ] **31.01** Record model loading cold time — actual implementation, regression and applicable runtime evidence.
- [ ] **31.02** Record REAPSELF package loading time — actual implementation, regression and applicable runtime evidence.
- [ ] **31.03** Measure cold prefill TPS — actual implementation, regression and applicable runtime evidence.

## Batch 265 — Primary (15 actions)

### REAP / REAPSELF — REAP Model ROM

- [ ] **24.01** Version ROM format — actual implementation, regression and applicable runtime evidence.
- [ ] **24.02** Bind source model SHA — actual implementation, regression and applicable runtime evidence.
- [ ] **24.03** Enumerate stored tensors — actual implementation, regression and applicable runtime evidence.

### Deep2 / native compute — Vulkan Q4/Q6 GEMV

- [ ] **07.01** Enumerate R9700 and RX7800XT physical adapters — actual implementation, regression and applicable runtime evidence.
- [ ] **07.02** Verify PCI and vendor identity — actual implementation, regression and applicable runtime evidence.
- [ ] **07.03** Validate Q4_K packed block geometry — actual implementation, regression and applicable runtime evidence.

### Beaconism / residency — Runtime Hotpatching

- [ ] **27.01** Resolve original tensor by model SHA — actual implementation, regression and applicable runtime evidence.
- [ ] **27.02** Validate patch type — actual implementation, regression and applicable runtime evidence.
- [ ] **27.03** Validate patch range — actual implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — ScreenPilot Vision

- [ ] **22.01** Capture fresh screen frame — actual implementation, regression and applicable runtime evidence.
- [ ] **22.02** Authenticate capture session — actual implementation, regression and applicable runtime evidence.
- [ ] **22.03** Enforce user action permissions — actual implementation, regression and applicable runtime evidence.

### Production release / services — Local API Server

- [ ] **16.01** Bind loopback server lifecycle — actual implementation, regression and applicable runtime evidence.
- [ ] **16.02** Implement model listing — actual implementation, regression and applicable runtime evidence.
- [ ] **16.03** Validate completion request JSON — actual implementation, regression and applicable runtime evidence.

## Batch 266 — Primary (15 actions)

### REAP / REAPSELF — REAPSELF

- [ ] **01.13** Verify package identity and L2 checksums — actual implementation, regression and applicable runtime evidence.
- [ ] **01.14** Connect device-resident reconstruction to consumers — actual implementation, regression and applicable runtime evidence.
- [ ] **01.15** Produce reproducible standalone REAPSELF certificate — actual implementation, regression and applicable runtime evidence.

### Deep2 / native compute — CPU Reference Backend

- [ ] **12.01** Choose deterministic scalar baseline — actual implementation, regression and applicable runtime evidence.
- [ ] **12.02** Validate Q4_K unpacking — actual implementation, regression and applicable runtime evidence.
- [ ] **12.03** Validate Q6_K unpacking — actual implementation, regression and applicable runtime evidence.

### Beaconism / residency — Beaconism

- [ ] **03.13** Prove no memoryless host-to-GPU spill — actual implementation, regression and applicable runtime evidence.
- [ ] **03.14** Stress concurrent session acquire/release — actual implementation, regression and applicable runtime evidence.
- [ ] **03.15** Certify live R9700/RX7800XT memory bounds — actual implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Original Architecture

- [ ] **04.13** Verify CPU/GPU architecture parity — actual implementation, regression and applicable runtime evidence.
- [ ] **04.14** Test source-independent runtime reload — actual implementation, regression and applicable runtime evidence.
- [ ] **04.15** Produce original architecture runtime certificate — actual implementation, regression and applicable runtime evidence.

### Production release / services — Colibri Provider

- [ ] **17.01** Discover local provider endpoint — actual implementation, regression and applicable runtime evidence.
- [ ] **17.02** Validate model listing schema — actual implementation, regression and applicable runtime evidence.
- [ ] **17.03** Select provider model — actual implementation, regression and applicable runtime evidence.

## Batch 267 — Primary (15 actions)

### REAP / REAPSELF — GPU Entropy Decoder

- [ ] **10.13** Reduce decoded host staging — actual implementation, regression and applicable runtime evidence.
- [ ] **10.14** Verify GPU lease handoff — actual implementation, regression and applicable runtime evidence.
- [ ] **10.15** Publish full-parity entropy receipt — actual implementation, regression and applicable runtime evidence.

### Deep2 / native compute — Architecture Support Matrix

- [ ] **15.01** Identify supported dense GPT model — actual implementation, regression and applicable runtime evidence.
- [ ] **15.02** Identify Llama/Qwen attention — actual implementation, regression and applicable runtime evidence.
- [ ] **15.03** Identify Nemotron hybrid blocks — actual implementation, regression and applicable runtime evidence.

### Beaconism / residency — Dual GPU Placement

- [ ] **11.13** Measure dual-GPU throughput — actual implementation, regression and applicable runtime evidence.
- [ ] **11.14** Measure transfer overhead — actual implementation, regression and applicable runtime evidence.
- [ ] **11.15** Issue dual-GPU acceptance receipt — actual implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Tokenizer & Streaming

- [ ] **14.13** Test troublesome model templates — actual implementation, regression and applicable runtime evidence.
- [ ] **14.14** Run long Unicode generation — actual implementation, regression and applicable runtime evidence.
- [ ] **14.15** Publish tokenizer acceptance — actual implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — Sunshine Integration

- [ ] **23.01** Locate canonical Sunshine implementation — actual implementation, regression and applicable runtime evidence.
- [ ] **23.02** Identify build target — actual implementation, regression and applicable runtime evidence.
- [ ] **23.03** Link native IDE command — actual implementation, regression and applicable runtime evidence.

## Batch 268 — Primary (15 actions)

### Deep2 / native compute — Deep2

- [ ] **02.13** Sustain dual-GPU decoding without fallback — actual implementation, regression and applicable runtime evidence.
- [ ] **02.14** Measure decode TPS and memory at fixed SHA — actual implementation, regression and applicable runtime evidence.
- [ ] **02.15** Issue R19/R20 native runtime acceptance receipts — actual implementation, regression and applicable runtime evidence.

### Beaconism / residency — KV Cache & Sessions

- [ ] **13.13** Compare GPU/CPU cache parity — actual implementation, regression and applicable runtime evidence.
- [ ] **13.14** Stress 1000 session reuses — actual implementation, regression and applicable runtime evidence.
- [ ] **13.15** Publish KV lifecycle receipt — actual implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Universal Emulator

- [ ] **25.13** Handle unsupported target explicitly — actual implementation, regression and applicable runtime evidence.
- [ ] **25.14** Test real representative workload — actual implementation, regression and applicable runtime evidence.
- [ ] **25.15** Publish emulator certificate — actual implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — Browser & WebView

- [ ] **21.01** Load HTTPS site — actual implementation, regression and applicable runtime evidence.
- [ ] **21.02** Handle certificate errors — actual implementation, regression and applicable runtime evidence.
- [ ] **21.03** Navigate forward/back — actual implementation, regression and applicable runtime evidence.

### Production release / services — Production Release

- [ ] **06.13** Perform clean-machine installer smoke — actual implementation, regression and applicable runtime evidence.
- [ ] **06.14** Freeze signed release manifest and hashes — actual implementation, regression and applicable runtime evidence.
- [ ] **06.15** Publish only after all mandatory gates PASS — actual implementation, regression and applicable runtime evidence.

## Batch 269 — Primary (15 actions)

### REAP / REAPSELF — Canonical Model Loader

- [ ] **26.13** Handle clean unload — actual implementation, regression and applicable runtime evidence.
- [ ] **26.14** Recover from bad package — actual implementation, regression and applicable runtime evidence.
- [ ] **26.15** Publish loader support matrix — actual implementation, regression and applicable runtime evidence.

### Beaconism / residency — Runtime Hotpatching

- [ ] **27.13** Exercise concurrent patch attempts — actual implementation, regression and applicable runtime evidence.
- [ ] **27.14** Remove archived no-op patch symbols — actual implementation, regression and applicable runtime evidence.
- [ ] **27.15** Publish patch correctness receipt — actual implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Configuration & Crypto

- [ ] **29.13** Detect embedded secrets — actual implementation, regression and applicable runtime evidence.
- [ ] **29.14** Validate dependency provenance — actual implementation, regression and applicable runtime evidence.
- [ ] **29.15** Publish config and security receipts — actual implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — TTS Engine

- [ ] **28.01** Initialize native TTS backend — actual implementation, regression and applicable runtime evidence.
- [ ] **28.02** Enumerate installed voices — actual implementation, regression and applicable runtime evidence.
- [ ] **28.03** Select requested voice — actual implementation, regression and applicable runtime evidence.

### Production release / services — CI, Stubs & Packaging

- [ ] **30.13** Generate artifact SHA-256 manifest — actual implementation, regression and applicable runtime evidence.
- [ ] **30.14** Perform clean checkout smoke — actual implementation, regression and applicable runtime evidence.
- [ ] **30.15** Block promotion on missing evidence — actual implementation, regression and applicable runtime evidence.

## Batch 270 — Primary (15 actions)

### REAP / REAPSELF — REAP Model ROM

- [ ] **24.13** Prove exact reconstruction where promised — actual implementation, regression and applicable runtime evidence.
- [ ] **24.14** Test memory-bounded ROM decode — actual implementation, regression and applicable runtime evidence.
- [ ] **24.15** Publish ROM certification — actual implementation, regression and applicable runtime evidence.

### Deep2 / native compute — SSM/Mamba Kernels

- [ ] **08.13** Test cancellation mid-scan — actual implementation, regression and applicable runtime evidence.
- [ ] **08.14** Measure SSM throughput — actual implementation, regression and applicable runtime evidence.
- [ ] **08.15** Publish SSM GPU certificate — actual implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Original Architecture

- [ ] **04.07** Exclude archived linker stubs — actual implementation, regression and applicable runtime evidence.
- [ ] **04.08** Validate model architecture metadata — actual implementation, regression and applicable runtime evidence.
- [ ] **04.09** Connect canonical REAP ROM loader — actual implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — Expanded IDE

- [ ] **05.13** Connect ScreenPilot vision inference — actual implementation, regression and applicable runtime evidence.
- [ ] **05.14** Run repeated IDE cold-start and shutdown — actual implementation, regression and applicable runtime evidence.
- [ ] **05.15** Certify editor+AI+agent E2E workflow — actual implementation, regression and applicable runtime evidence.

### Production release / services — Performance, Soak & Certification

- [ ] **31.13** Run cancellation/device-loss storm — actual implementation, regression and applicable runtime evidence.
- [ ] **31.14** Verify source-bound all-green receipts — actual implementation, regression and applicable runtime evidence.
- [ ] **31.15** Freeze signed production certificate — actual implementation, regression and applicable runtime evidence.

## Batch 271 — Kicker (15 actions)

### REAP / REAPSELF — REAPSELF

- [ ] **01.07** Prove range-entropy decoder exactness — actual implementation, regression and applicable runtime evidence.
- [ ] **01.08** Verify GPU Fenwick decoder against CPU on every record — actual implementation, regression and applicable runtime evidence.
- [ ] **01.09** Reject corrupt record before output publication — actual implementation, regression and applicable runtime evidence.

### Deep2 / native compute — Native MoE Stability

- [ ] **09.13** Compare original/reduced coherent generation — actual implementation, regression and applicable runtime evidence.
- [ ] **09.14** Run 1K-token MoE endurance — actual implementation, regression and applicable runtime evidence.
- [ ] **09.15** Publish device-loss-free MoE receipt — actual implementation, regression and applicable runtime evidence.

### Beaconism / residency — Beaconism

- [ ] **03.07** Verify reentrant observer callbacks — actual implementation, regression and applicable runtime evidence.
- [ ] **03.08** Account RAM alignment and mapped bytes — actual implementation, regression and applicable runtime evidence.
- [ ] **03.09** Account external GPU reservations — actual implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — Debug Adapter

- [ ] **19.13** Restart debug session — actual implementation, regression and applicable runtime evidence.
- [ ] **19.14** Clean stale debug resources — actual implementation, regression and applicable runtime evidence.
- [ ] **19.15** Publish DAP integration receipt — actual implementation, regression and applicable runtime evidence.

### Production release / services — Local API Server

- [ ] **16.13** Handle request timeouts — actual implementation, regression and applicable runtime evidence.
- [ ] **16.14** Run sustained 100-client test — actual implementation, regression and applicable runtime evidence.
- [ ] **16.15** Publish server compatibility receipt — actual implementation, regression and applicable runtime evidence.

## Batch 272 — Kicker (15 actions)

### REAP / REAPSELF — GPU Entropy Decoder

- [ ] **10.07** Validate GPU block offsets — actual implementation, regression and applicable runtime evidence.
- [ ] **10.08** Reject truncated block transfer — actual implementation, regression and applicable runtime evidence.
- [ ] **10.09** Handle GPU decoder cancellation — actual implementation, regression and applicable runtime evidence.

### Deep2 / native compute — Vulkan Q4/Q6 GEMV

- [ ] **07.13** Test async fence completion — actual implementation, regression and applicable runtime evidence.
- [ ] **07.14** Benchmark warm/cold GPU decode — actual implementation, regression and applicable runtime evidence.
- [ ] **07.15** Publish Q4/Q6 GPU parity receipt — actual implementation, regression and applicable runtime evidence.

### Beaconism / residency — Dual GPU Placement

- [ ] **11.07** Track command-buffer ownership — actual implementation, regression and applicable runtime evidence.
- [ ] **11.08** Test draft/target split — actual implementation, regression and applicable runtime evidence.
- [ ] **11.09** Test device-specific quarantine — actual implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Tokenizer & Streaming

- [ ] **14.07** Reject invalid continuation bytes — actual implementation, regression and applicable runtime evidence.
- [ ] **14.08** Handle cancellation mid-codepoint — actual implementation, regression and applicable runtime evidence.
- [ ] **14.09** Apply EOS and stop sequences — actual implementation, regression and applicable runtime evidence.

### Production release / services — Colibri Provider

- [ ] **17.13** Integrate agent execution — actual implementation, regression and applicable runtime evidence.
- [ ] **17.14** Record provider fallback reason — actual implementation, regression and applicable runtime evidence.
- [ ] **17.15** Publish Colibri E2E receipt — actual implementation, regression and applicable runtime evidence.

## Batch 273 — Kicker (15 actions)

### REAP / REAPSELF — Canonical Model Loader

- [ ] **26.07** Validate tokenizer compatibility — actual implementation, regression and applicable runtime evidence.
- [ ] **26.08** Determine architecture — actual implementation, regression and applicable runtime evidence.
- [ ] **26.09** Choose CPU/Vulkan backend — actual implementation, regression and applicable runtime evidence.

### Deep2 / native compute — CPU Reference Backend

- [ ] **12.13** Detect nonfinite logits — actual implementation, regression and applicable runtime evidence.
- [ ] **12.14** Check CPU fallback ownership — actual implementation, regression and applicable runtime evidence.
- [ ] **12.15** Publish scalar reference hash — actual implementation, regression and applicable runtime evidence.

### Beaconism / residency — KV Cache & Sessions

- [ ] **13.07** Test cache layout across GQA heads — actual implementation, regression and applicable runtime evidence.
- [ ] **13.08** Handle cancellation cleanup — actual implementation, regression and applicable runtime evidence.
- [ ] **13.09** Handle unload/reload cleanup — actual implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Universal Emulator

- [ ] **25.07** Validate resource bounds — actual implementation, regression and applicable runtime evidence.
- [ ] **25.08** Test deterministic execution — actual implementation, regression and applicable runtime evidence.
- [ ] **25.09** Expose step/run/pause API — actual implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — Integrated Terminal

- [ ] **20.13** Reopen terminal session — actual implementation, regression and applicable runtime evidence.
- [ ] **20.14** Stress repeated command execution — actual implementation, regression and applicable runtime evidence.
- [ ] **20.15** Publish terminal acceptance — actual implementation, regression and applicable runtime evidence.

## Batch 274 — Kicker (15 actions)

### Deep2 / native compute — Architecture Support Matrix

- [ ] **15.13** Compare Vulkan logits — actual implementation, regression and applicable runtime evidence.
- [ ] **15.14** Record per-family limitations — actual implementation, regression and applicable runtime evidence.
- [ ] **15.15** Publish architecture support matrix — actual implementation, regression and applicable runtime evidence.

### Beaconism / residency — Runtime Hotpatching

- [ ] **27.07** Reconstruct immutable base — actual implementation, regression and applicable runtime evidence.
- [ ] **27.08** Avoid patch ordering drift — actual implementation, regression and applicable runtime evidence.
- [ ] **27.09** Invalidate CPU cache — actual implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Configuration & Crypto

- [ ] **29.07** Validate server endpoints — actual implementation, regression and applicable runtime evidence.
- [ ] **29.08** Migrate old configuration — actual implementation, regression and applicable runtime evidence.
- [ ] **29.09** Inventory Carmilla cipher algorithm — actual implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — Agentic Runtime

- [ ] **18.13** Test repeated tool-failure recovery — actual implementation, regression and applicable runtime evidence.
- [ ] **18.14** Benchmark cold and warm runs — actual implementation, regression and applicable runtime evidence.
- [ ] **18.15** Publish agent reliability receipt — actual implementation, regression and applicable runtime evidence.

### Production release / services — Production Release

- [ ] **06.07** Build Win32 native Release cleanly — actual implementation, regression and applicable runtime evidence.
- [ ] **06.08** Build Linux reference closure targets — actual implementation, regression and applicable runtime evidence.
- [ ] **06.09** Detect unresolved symbols and no-op stubs — actual implementation, regression and applicable runtime evidence.

## Batch 275 — Kicker (15 actions)

### REAP / REAPSELF — REAP Model ROM

- [ ] **24.07** Reject corrupt ROM input — actual implementation, regression and applicable runtime evidence.
- [ ] **24.08** Support stream-only ROM loader — actual implementation, regression and applicable runtime evidence.
- [ ] **24.09** Map ROM architecture — actual implementation, regression and applicable runtime evidence.

### Beaconism / residency — Beaconism

- [ ] **03.10** Reject device-unsafe placement after quarantine — actual implementation, regression and applicable runtime evidence.
- [ ] **03.11** Recover only drained device generations — actual implementation, regression and applicable runtime evidence.
- [ ] **03.12** Track cross-GPU ownership and transfers — actual implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Original Architecture

- [ ] **04.10** Connect native emulator execution — actual implementation, regression and applicable runtime evidence.
- [ ] **04.11** Verify MASM symbol ownership — actual implementation, regression and applicable runtime evidence.
- [ ] **04.12** Connect GPU tensor consumption — actual implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — ScreenPilot Vision

- [ ] **22.13** Cancel in-progress action — actual implementation, regression and applicable runtime evidence.
- [ ] **22.14** Stress see-reason-act loop — actual implementation, regression and applicable runtime evidence.
- [ ] **22.15** Publish visual inference E2E receipt — actual implementation, regression and applicable runtime evidence.

### Production release / services — CI, Stubs & Packaging

- [ ] **30.07** Enumerate linked native symbols — actual implementation, regression and applicable runtime evidence.
- [ ] **30.08** Identify reachable no-op stubs — actual implementation, regression and applicable runtime evidence.
- [ ] **30.09** Replace production placeholders — actual implementation, regression and applicable runtime evidence.

## Batch 276 — Kicker (15 actions)

### REAP / REAPSELF — REAPSELF

- [ ] **01.10** Bound transient scratch workspace — actual implementation, regression and applicable runtime evidence.
- [ ] **01.11** Enforce host-only Beaconism admission in memoryless mode — actual implementation, regression and applicable runtime evidence.
- [ ] **01.12** Release generation-qualified reservations on every exit — actual implementation, regression and applicable runtime evidence.

### Deep2 / native compute — Deep2

- [ ] **02.07** Complete SSM causal convolution — actual implementation, regression and applicable runtime evidence.
- [ ] **02.08** Complete SSM recurrent update — actual implementation, regression and applicable runtime evidence.
- [ ] **02.09** Complete gated attention parity — actual implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Tokenizer & Streaming

- [ ] **14.10** Prevent duplicate streamed bytes — actual implementation, regression and applicable runtime evidence.
- [ ] **14.11** Verify server/client stream agreement — actual implementation, regression and applicable runtime evidence.
- [ ] **14.12** Compare reference token IDs — actual implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — Sunshine Integration

- [ ] **23.13** Test Windows runtime lifecycle — actual implementation, regression and applicable runtime evidence.
- [ ] **23.14** Package required components — actual implementation, regression and applicable runtime evidence.
- [ ] **23.15** Publish Sunshine acceptance — actual implementation, regression and applicable runtime evidence.

### Production release / services — Performance, Soak & Certification

- [ ] **31.07** Record GPU submissions per token — actual implementation, regression and applicable runtime evidence.
- [ ] **31.08** Measure cache hit ratio — actual implementation, regression and applicable runtime evidence.
- [ ] **31.09** Measure reconstruction throughput — actual implementation, regression and applicable runtime evidence.

## Batch 277 — Kicker (15 actions)

### REAP / REAPSELF — GPU Entropy Decoder

- [ ] **10.10** Compare all entropy blocks to CPU — actual implementation, regression and applicable runtime evidence.
- [ ] **10.11** Investigate historical 563/566 failures — actual implementation, regression and applicable runtime evidence.
- [ ] **10.12** Prohibit silent CPU fallback in certified path — actual implementation, regression and applicable runtime evidence.

### Deep2 / native compute — SSM/Mamba Kernels

- [ ] **08.07** Reject state dimension overflow — actual implementation, regression and applicable runtime evidence.
- [ ] **08.08** Support chunked prefill — actual implementation, regression and applicable runtime evidence.
- [ ] **08.09** Support token-by-token decode — actual implementation, regression and applicable runtime evidence.

### Beaconism / residency — Dual GPU Placement

- [ ] **11.10** Rebalance after device loss — actual implementation, regression and applicable runtime evidence.
- [ ] **11.11** Verify single-GPU fallback quality — actual implementation, regression and applicable runtime evidence.
- [ ] **11.12** Run concurrent agent decode — actual implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — Browser & WebView

- [ ] **21.13** Observe WebView dependency packaging — actual implementation, regression and applicable runtime evidence.
- [ ] **21.14** Test repeated open/close — actual implementation, regression and applicable runtime evidence.
- [ ] **21.15** Publish browser acceptance — actual implementation, regression and applicable runtime evidence.

### Production release / services — Local API Server

- [ ] **16.07** Enforce concurrent request admission — actual implementation, regression and applicable runtime evidence.
- [ ] **16.08** Reject oversized payloads — actual implementation, regression and applicable runtime evidence.
- [ ] **16.09** Bound worker threads — actual implementation, regression and applicable runtime evidence.

## Batch 278 — Kicker (15 actions)

### REAP / REAPSELF — Canonical Model Loader

- [ ] **26.10** Request residency admission — actual implementation, regression and applicable runtime evidence.
- [ ] **26.11** Report progress — actual implementation, regression and applicable runtime evidence.
- [ ] **26.12** Support cancellation — actual implementation, regression and applicable runtime evidence.

### Deep2 / native compute — Native MoE Stability

- [ ] **09.07** Synchronize expert output reduction — actual implementation, regression and applicable runtime evidence.
- [ ] **09.08** Recover from injected device loss — actual implementation, regression and applicable runtime evidence.
- [ ] **09.09** Quarantine only failing GPU — actual implementation, regression and applicable runtime evidence.

### Beaconism / residency — KV Cache & Sessions

- [ ] **13.10** Verify truncated-context policy — actual implementation, regression and applicable runtime evidence.
- [ ] **13.11** Verify dual-GPU KV owner — actual implementation, regression and applicable runtime evidence.
- [ ] **13.12** Test 100K-token metadata bounds — actual implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Universal Emulator

- [ ] **25.10** Connect DAP debugger — actual implementation, regression and applicable runtime evidence.
- [ ] **25.11** Connect IDE view — actual implementation, regression and applicable runtime evidence.
- [ ] **25.12** Integrate ROM model loader — actual implementation, regression and applicable runtime evidence.

### Production release / services — Colibri Provider

- [ ] **17.07** Handle malformed JSON chunks — actual implementation, regression and applicable runtime evidence.
- [ ] **17.08** Cancel in-flight request — actual implementation, regression and applicable runtime evidence.
- [ ] **17.09** Reconnect after transport loss — actual implementation, regression and applicable runtime evidence.

## Batch 279 — Kicker (15 actions)

### REAP / REAPSELF — REAP Model ROM

- [ ] **24.10** Connect REAPSELF records — actual implementation, regression and applicable runtime evidence.
- [ ] **24.11** Connect Deep2 runtime — actual implementation, regression and applicable runtime evidence.
- [ ] **24.12** Support format migration — actual implementation, regression and applicable runtime evidence.

### Deep2 / native compute — Vulkan Q4/Q6 GEMV

- [ ] **07.07** Bound shader dispatch dimensions — actual implementation, regression and applicable runtime evidence.
- [ ] **07.08** Reject zero-size dispatch — actual implementation, regression and applicable runtime evidence.
- [ ] **07.09** Test 5632-to-32000 lm_head geometry — actual implementation, regression and applicable runtime evidence.

### Beaconism / residency — Runtime Hotpatching

- [ ] **27.10** Invalidate GPU residency — actual implementation, regression and applicable runtime evidence.
- [ ] **27.11** Coordinate active requests — actual implementation, regression and applicable runtime evidence.
- [ ] **27.12** Reject stale model identity — actual implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Configuration & Crypto

- [ ] **29.10** Verify nonce uniqueness — actual implementation, regression and applicable runtime evidence.
- [ ] **29.11** Verify key lifecycle — actual implementation, regression and applicable runtime evidence.
- [ ] **29.12** Reject tampered encrypted package — actual implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — TTS Engine

- [ ] **28.13** Expose agent tool safely — actual implementation, regression and applicable runtime evidence.
- [ ] **28.14** Test 100 repeated syntheses — actual implementation, regression and applicable runtime evidence.
- [ ] **28.15** Publish TTS acceptance — actual implementation, regression and applicable runtime evidence.

## Batch 280 — Kicker (15 actions)

### Deep2 / native compute — CPU Reference Backend

- [ ] **12.07** Verify RoPE positions — actual implementation, regression and applicable runtime evidence.
- [ ] **12.08** Verify MoE router and expert GEMV — actual implementation, regression and applicable runtime evidence.
- [ ] **12.09** Verify SSM state updates — actual implementation, regression and applicable runtime evidence.

### Beaconism / residency — Beaconism

- [ ] **03.04** Preserve pinned residency through eviction — actual implementation, regression and applicable runtime evidence.
- [ ] **03.05** Bound prefetch queue and cancellation — actual implementation, regression and applicable runtime evidence.
- [ ] **03.06** Drain shutdown futures before destruction — actual implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Original Architecture

- [ ] **04.04** Check patch toggle and removal rollback — actual implementation, regression and applicable runtime evidence.
- [ ] **04.05** Bound base-plus-patch-plus-staging memory — actual implementation, regression and applicable runtime evidence.
- [ ] **04.06** Resolve real native backend entrypoints — actual implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — Expanded IDE

- [ ] **05.07** Run DAP launch/step/stop smoke — actual implementation, regression and applicable runtime evidence.
- [ ] **05.08** Verify browser HTTPS and DOM — actual implementation, regression and applicable runtime evidence.
- [ ] **05.09** Verify workspace indexing and file search — actual implementation, regression and applicable runtime evidence.

### Production release / services — Production Release

- [ ] **06.10** Build independently reproducible package — actual implementation, regression and applicable runtime evidence.
- [ ] **06.11** Inventory shipping binary dependencies — actual implementation, regression and applicable runtime evidence.
- [ ] **06.12** Capture dual-GPU hardware receipts — actual implementation, regression and applicable runtime evidence.
