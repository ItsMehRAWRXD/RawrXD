# Wave 20 — batches 181–200: implementation and evidence closure

Pinned production checkpoint: `2827d86298c7b6a283bb3f3e9da2e726eb472249`. 20 batches × 15 actions, using 300 distinct canonical master IDs across all 31 master batches. Prior rotations scheduled all 465 master IDs; this is an execution refresh, not an increase in unique requirements or completion evidence. Five groups of three per batch, rotating the sixth ledger. Prioritize actual missing code and real acceptance rather than repeating already-passing tests without cause.

## Current source contributions and blockers

- PR #223: new commit `7d126674f1a42b9686e212641b782c341e1f9de9` clears stale model template metadata on reinitialization and adds four regression assertions to the existing prompt policy test. Compilation, CTest and real-model prompt integration pending. Preserve system-role and exact-EOS fixes already on that branch.
- PR #213: score-driven MoE routing reconciled in the prior wave; verify current production integration and real model projection/expert execution; portable top-K contract alone is not GPU inference.
- PR #198: production still permits generation-free GPU pending/completion while the draft rejects these APIs. Audit and migrate shipping callers before applying the behavior change, preserve newer accounting saturation protections. PR #200 elastic residency remains separate. Physical fence/lease retirement tests mandatory.
- PR #218: moving-ref inspection fix is diagnostic, not an atomic merge lock. Use pinned source, check ref drift and consolidate unique changes. No stale overwrite.
- PR #190: corrected static regression upstream; actual historical launcher GUI on interactive Windows remains mandatory. #203 was closed without PR merge in prior check; verify actual file operations and launcher compatibility in production, not PR status alone.
- PR #206: device lease reconstruction region and associated tests verified upstream in prior wave; retain newer codec changes. Physical GPU entropy and zero-copy consumption remain open.
- Release: reconcile #221/#222 receipt overlap and #215 release integrity against actual upstream changes. No production publication from unverified receipts.

## Execution requirements

For each item inspect the current active implementation, fix missing behavior, execute named positive and negative tests, attach exact source SHA and raw artifacts, run actual model/device/desktop acceptance where applicable. Mark blocked or failed explicitly. No checkbox is complete merely because this document exists. The [465-target master](./31_batch_465_target_ledger_20261207.md), [36-subsystem definition](./36_subsystem_backend_definition_of_done_20261207.md), and [48-obligation Beaconism/backend matrix](./complete_ide_subsystem_and_backend_exit_matrix_20261207.md) remain authoritative.

- REAP / REAPSELF: 51 actions
- Deep2 / native compute: 51 actions
- Beaconism / residency: 51 actions
- Original architecture / runtime: 51 actions
- Expanded IDE / tools: 48 actions
- Production release / services: 48 actions

## Batch 181 — Primary (15 actions)

### REAP / REAPSELF — GPU Entropy Decoder

- [ ] **10.13** Reduce decoded host staging — source implementation, named regression, applicable runtime receipt.
- [ ] **10.14** Verify GPU lease handoff — source implementation, named regression, applicable runtime receipt.
- [ ] **10.15** Publish full-parity entropy receipt — source implementation, named regression, applicable runtime receipt.

### Deep2 / native compute — SSM/Mamba Kernels

- [ ] **08.13** Test cancellation mid-scan — source implementation, named regression, applicable runtime receipt.
- [ ] **08.14** Measure SSM throughput — source implementation, named regression, applicable runtime receipt.
- [ ] **08.15** Publish SSM GPU certificate — source implementation, named regression, applicable runtime receipt.

### Beaconism / residency — Beaconism

- [ ] **03.13** Prove no memoryless host-to-GPU spill — source implementation, named regression, applicable runtime receipt.
- [ ] **03.14** Stress concurrent session acquire/release — source implementation, named regression, applicable runtime receipt.
- [ ] **03.15** Certify live R9700/RX7800XT memory bounds — source implementation, named regression, applicable runtime receipt.

### Original architecture / runtime — Original Architecture

- [ ] **04.13** Verify CPU/GPU architecture parity — source implementation, named regression, applicable runtime receipt.
- [ ] **04.14** Test source-independent runtime reload — source implementation, named regression, applicable runtime receipt.
- [ ] **04.15** Produce original architecture runtime certificate — source implementation, named regression, applicable runtime receipt.

### Production release / services — Production Release

- [ ] **06.13** Perform clean-machine installer smoke — source implementation, named regression, applicable runtime receipt.
- [ ] **06.14** Freeze signed release manifest and hashes — source implementation, named regression, applicable runtime receipt.
- [ ] **06.15** Publish only after all mandatory gates PASS — source implementation, named regression, applicable runtime receipt.

## Batch 182 — Primary (15 actions)

### REAP / REAPSELF — REAPSELF

- [ ] **01.13** Verify package identity and L2 checksums — source implementation, named regression, applicable runtime receipt.
- [ ] **01.14** Connect device-resident reconstruction to consumers — source implementation, named regression, applicable runtime receipt.
- [ ] **01.15** Produce reproducible standalone REAPSELF certificate — source implementation, named regression, applicable runtime receipt.

### Deep2 / native compute — Native MoE Stability

- [ ] **09.13** Compare original/reduced coherent generation — source implementation, named regression, applicable runtime receipt.
- [ ] **09.14** Run 1K-token MoE endurance — source implementation, named regression, applicable runtime receipt.
- [ ] **09.15** Publish device-loss-free MoE receipt — source implementation, named regression, applicable runtime receipt.

### Beaconism / residency — Dual GPU Placement

- [ ] **11.13** Measure dual-GPU throughput — source implementation, named regression, applicable runtime receipt.
- [ ] **11.14** Measure transfer overhead — source implementation, named regression, applicable runtime receipt.
- [ ] **11.15** Issue dual-GPU acceptance receipt — source implementation, named regression, applicable runtime receipt.

### Original architecture / runtime — Tokenizer & Streaming

- [ ] **14.13** Test troublesome model templates — source implementation, named regression, applicable runtime receipt.
- [ ] **14.14** Run long Unicode generation — source implementation, named regression, applicable runtime receipt.
- [ ] **14.15** Publish tokenizer acceptance — source implementation, named regression, applicable runtime receipt.

### Expanded IDE / tools — Expanded IDE

- [ ] **05.13** Connect ScreenPilot vision inference — source implementation, named regression, applicable runtime receipt.
- [ ] **05.14** Run repeated IDE cold-start and shutdown — source implementation, named regression, applicable runtime receipt.
- [ ] **05.15** Certify editor+AI+agent E2E workflow — source implementation, named regression, applicable runtime receipt.

## Batch 183 — Primary (15 actions)

### Deep2 / native compute — Deep2

- [ ] **02.13** Sustain dual-GPU decoding without fallback — source implementation, named regression, applicable runtime receipt.
- [ ] **02.14** Measure decode TPS and memory at fixed SHA — source implementation, named regression, applicable runtime receipt.
- [ ] **02.15** Issue R19/R20 native runtime acceptance receipts — source implementation, named regression, applicable runtime receipt.

### Beaconism / residency — Runtime Hotpatching

- [ ] **27.13** Exercise concurrent patch attempts — source implementation, named regression, applicable runtime receipt.
- [ ] **27.14** Remove archived no-op patch symbols — source implementation, named regression, applicable runtime receipt.
- [ ] **27.15** Publish patch correctness receipt — source implementation, named regression, applicable runtime receipt.

### Original architecture / runtime — Universal Emulator

- [ ] **25.13** Handle unsupported target explicitly — source implementation, named regression, applicable runtime receipt.
- [ ] **25.14** Test real representative workload — source implementation, named regression, applicable runtime receipt.
- [ ] **25.15** Publish emulator certificate — source implementation, named regression, applicable runtime receipt.

### Expanded IDE / tools — Debug Adapter

- [ ] **19.13** Restart debug session — source implementation, named regression, applicable runtime receipt.
- [ ] **19.14** Clean stale debug resources — source implementation, named regression, applicable runtime receipt.
- [ ] **19.15** Publish DAP integration receipt — source implementation, named regression, applicable runtime receipt.

### Production release / services — Performance, Soak & Certification

- [ ] **31.13** Run cancellation/device-loss storm — source implementation, named regression, applicable runtime receipt.
- [ ] **31.14** Verify source-bound all-green receipts — source implementation, named regression, applicable runtime receipt.
- [ ] **31.15** Freeze signed production certificate — source implementation, named regression, applicable runtime receipt.

## Batch 184 — Primary (15 actions)

### REAP / REAPSELF — REAP Model ROM

- [ ] **24.13** Prove exact reconstruction where promised — source implementation, named regression, applicable runtime receipt.
- [ ] **24.14** Test memory-bounded ROM decode — source implementation, named regression, applicable runtime receipt.
- [ ] **24.15** Publish ROM certification — source implementation, named regression, applicable runtime receipt.

### Beaconism / residency — KV Cache & Sessions

- [ ] **13.13** Compare GPU/CPU cache parity — source implementation, named regression, applicable runtime receipt.
- [ ] **13.14** Stress 1000 session reuses — source implementation, named regression, applicable runtime receipt.
- [ ] **13.15** Publish KV lifecycle receipt — source implementation, named regression, applicable runtime receipt.

### Original architecture / runtime — Configuration & Crypto

- [ ] **29.13** Detect embedded secrets — source implementation, named regression, applicable runtime receipt.
- [ ] **29.14** Validate dependency provenance — source implementation, named regression, applicable runtime receipt.
- [ ] **29.15** Publish config and security receipts — source implementation, named regression, applicable runtime receipt.

### Expanded IDE / tools — Integrated Terminal

- [ ] **20.13** Reopen terminal session — source implementation, named regression, applicable runtime receipt.
- [ ] **20.14** Stress repeated command execution — source implementation, named regression, applicable runtime receipt.
- [ ] **20.15** Publish terminal acceptance — source implementation, named regression, applicable runtime receipt.

### Production release / services — CI, Stubs & Packaging

- [ ] **30.13** Generate artifact SHA-256 manifest — source implementation, named regression, applicable runtime receipt.
- [ ] **30.14** Perform clean checkout smoke — source implementation, named regression, applicable runtime receipt.
- [ ] **30.15** Block promotion on missing evidence — source implementation, named regression, applicable runtime receipt.

## Batch 185 — Primary (15 actions)

### REAP / REAPSELF — Canonical Model Loader

- [ ] **26.13** Handle clean unload — source implementation, named regression, applicable runtime receipt.
- [ ] **26.14** Recover from bad package — source implementation, named regression, applicable runtime receipt.
- [ ] **26.15** Publish loader support matrix — source implementation, named regression, applicable runtime receipt.

### Deep2 / native compute — Vulkan Q4/Q6 GEMV

- [ ] **07.13** Test async fence completion — source implementation, named regression, applicable runtime receipt.
- [ ] **07.14** Benchmark warm/cold GPU decode — source implementation, named regression, applicable runtime receipt.
- [ ] **07.15** Publish Q4/Q6 GPU parity receipt — source implementation, named regression, applicable runtime receipt.

### Original architecture / runtime — Original Architecture

- [ ] **04.07** Exclude archived linker stubs — source implementation, named regression, applicable runtime receipt.
- [ ] **04.08** Validate model architecture metadata — source implementation, named regression, applicable runtime receipt.
- [ ] **04.09** Connect canonical REAP ROM loader — source implementation, named regression, applicable runtime receipt.

### Expanded IDE / tools — Agentic Runtime

- [ ] **18.13** Test repeated tool-failure recovery — source implementation, named regression, applicable runtime receipt.
- [ ] **18.14** Benchmark cold and warm runs — source implementation, named regression, applicable runtime receipt.
- [ ] **18.15** Publish agent reliability receipt — source implementation, named regression, applicable runtime receipt.

### Production release / services — Local API Server

- [ ] **16.13** Handle request timeouts — source implementation, named regression, applicable runtime receipt.
- [ ] **16.14** Run sustained 100-client test — source implementation, named regression, applicable runtime receipt.
- [ ] **16.15** Publish server compatibility receipt — source implementation, named regression, applicable runtime receipt.

## Batch 186 — Primary (15 actions)

### REAP / REAPSELF — GPU Entropy Decoder

- [ ] **10.07** Validate GPU block offsets — source implementation, named regression, applicable runtime receipt.
- [ ] **10.08** Reject truncated block transfer — source implementation, named regression, applicable runtime receipt.
- [ ] **10.09** Handle GPU decoder cancellation — source implementation, named regression, applicable runtime receipt.

### Deep2 / native compute — Architecture Support Matrix

- [ ] **15.13** Compare Vulkan logits — source implementation, named regression, applicable runtime receipt.
- [ ] **15.14** Record per-family limitations — source implementation, named regression, applicable runtime receipt.
- [ ] **15.15** Publish architecture support matrix — source implementation, named regression, applicable runtime receipt.

### Beaconism / residency — Beaconism

- [ ] **03.07** Verify reentrant observer callbacks — source implementation, named regression, applicable runtime receipt.
- [ ] **03.08** Account RAM alignment and mapped bytes — source implementation, named regression, applicable runtime receipt.
- [ ] **03.09** Account external GPU reservations — source implementation, named regression, applicable runtime receipt.

### Expanded IDE / tools — ScreenPilot Vision

- [ ] **22.13** Cancel in-progress action — source implementation, named regression, applicable runtime receipt.
- [ ] **22.14** Stress see-reason-act loop — source implementation, named regression, applicable runtime receipt.
- [ ] **22.15** Publish visual inference E2E receipt — source implementation, named regression, applicable runtime receipt.

### Production release / services — Colibri Provider

- [ ] **17.13** Integrate agent execution — source implementation, named regression, applicable runtime receipt.
- [ ] **17.14** Record provider fallback reason — source implementation, named regression, applicable runtime receipt.
- [ ] **17.15** Publish Colibri E2E receipt — source implementation, named regression, applicable runtime receipt.

## Batch 187 — Primary (15 actions)

### REAP / REAPSELF — REAPSELF

- [ ] **01.07** Prove range-entropy decoder exactness — source implementation, named regression, applicable runtime receipt.
- [ ] **01.08** Verify GPU Fenwick decoder against CPU on every record — source implementation, named regression, applicable runtime receipt.
- [ ] **01.09** Reject corrupt record before output publication — source implementation, named regression, applicable runtime receipt.

### Deep2 / native compute — CPU Reference Backend

- [ ] **12.13** Detect nonfinite logits — source implementation, named regression, applicable runtime receipt.
- [ ] **12.14** Check CPU fallback ownership — source implementation, named regression, applicable runtime receipt.
- [ ] **12.15** Publish scalar reference hash — source implementation, named regression, applicable runtime receipt.

### Beaconism / residency — Dual GPU Placement

- [ ] **11.07** Track command-buffer ownership — source implementation, named regression, applicable runtime receipt.
- [ ] **11.08** Test draft/target split — source implementation, named regression, applicable runtime receipt.
- [ ] **11.09** Test device-specific quarantine — source implementation, named regression, applicable runtime receipt.

### Original architecture / runtime — Tokenizer & Streaming

- [ ] **14.07** Reject invalid continuation bytes — source implementation, named regression, applicable runtime receipt.
- [ ] **14.08** Handle cancellation mid-codepoint — source implementation, named regression, applicable runtime receipt.
- [ ] **14.09** Apply EOS and stop sequences — source implementation, named regression, applicable runtime receipt.

### Production release / services — Production Release

- [ ] **06.07** Build Win32 native Release cleanly — source implementation, named regression, applicable runtime receipt.
- [ ] **06.08** Build Linux reference closure targets — source implementation, named regression, applicable runtime receipt.
- [ ] **06.09** Detect unresolved symbols and no-op stubs — source implementation, named regression, applicable runtime receipt.

## Batch 188 — Primary (15 actions)

### REAP / REAPSELF — REAP Model ROM

- [ ] **24.07** Reject corrupt ROM input — source implementation, named regression, applicable runtime receipt.
- [ ] **24.08** Support stream-only ROM loader — source implementation, named regression, applicable runtime receipt.
- [ ] **24.09** Map ROM architecture — source implementation, named regression, applicable runtime receipt.

### Deep2 / native compute — SSM/Mamba Kernels

- [ ] **08.07** Reject state dimension overflow — source implementation, named regression, applicable runtime receipt.
- [ ] **08.08** Support chunked prefill — source implementation, named regression, applicable runtime receipt.
- [ ] **08.09** Support token-by-token decode — source implementation, named regression, applicable runtime receipt.

### Beaconism / residency — Runtime Hotpatching

- [ ] **27.07** Reconstruct immutable base — source implementation, named regression, applicable runtime receipt.
- [ ] **27.08** Avoid patch ordering drift — source implementation, named regression, applicable runtime receipt.
- [ ] **27.09** Invalidate CPU cache — source implementation, named regression, applicable runtime receipt.

### Original architecture / runtime — Universal Emulator

- [ ] **25.07** Validate resource bounds — source implementation, named regression, applicable runtime receipt.
- [ ] **25.08** Test deterministic execution — source implementation, named regression, applicable runtime receipt.
- [ ] **25.09** Expose step/run/pause API — source implementation, named regression, applicable runtime receipt.

### Expanded IDE / tools — Sunshine Integration

- [ ] **23.13** Test Windows runtime lifecycle — source implementation, named regression, applicable runtime receipt.
- [ ] **23.14** Package required components — source implementation, named regression, applicable runtime receipt.
- [ ] **23.15** Publish Sunshine acceptance — source implementation, named regression, applicable runtime receipt.

## Batch 189 — Primary (15 actions)

### Deep2 / native compute — Native MoE Stability

- [ ] **09.07** Synchronize expert output reduction — source implementation, named regression, applicable runtime receipt.
- [ ] **09.08** Recover from injected device loss — source implementation, named regression, applicable runtime receipt.
- [ ] **09.09** Quarantine only failing GPU — source implementation, named regression, applicable runtime receipt.

### Beaconism / residency — KV Cache & Sessions

- [ ] **13.07** Test cache layout across GQA heads — source implementation, named regression, applicable runtime receipt.
- [ ] **13.08** Handle cancellation cleanup — source implementation, named regression, applicable runtime receipt.
- [ ] **13.09** Handle unload/reload cleanup — source implementation, named regression, applicable runtime receipt.

### Original architecture / runtime — Configuration & Crypto

- [ ] **29.07** Validate server endpoints — source implementation, named regression, applicable runtime receipt.
- [ ] **29.08** Migrate old configuration — source implementation, named regression, applicable runtime receipt.
- [ ] **29.09** Inventory Carmilla cipher algorithm — source implementation, named regression, applicable runtime receipt.

### Expanded IDE / tools — Browser & WebView

- [ ] **21.13** Observe WebView dependency packaging — source implementation, named regression, applicable runtime receipt.
- [ ] **21.14** Test repeated open/close — source implementation, named regression, applicable runtime receipt.
- [ ] **21.15** Publish browser acceptance — source implementation, named regression, applicable runtime receipt.

### Production release / services — Performance, Soak & Certification

- [ ] **31.07** Record GPU submissions per token — source implementation, named regression, applicable runtime receipt.
- [ ] **31.08** Measure cache hit ratio — source implementation, named regression, applicable runtime receipt.
- [ ] **31.09** Measure reconstruction throughput — source implementation, named regression, applicable runtime receipt.

## Batch 190 — Primary (15 actions)

### REAP / REAPSELF — Canonical Model Loader

- [ ] **26.07** Validate tokenizer compatibility — source implementation, named regression, applicable runtime receipt.
- [ ] **26.08** Determine architecture — source implementation, named regression, applicable runtime receipt.
- [ ] **26.09** Choose CPU/Vulkan backend — source implementation, named regression, applicable runtime receipt.

### Beaconism / residency — Beaconism

- [ ] **03.01** Enforce generation-qualified admission/release — source implementation, named regression, applicable runtime receipt.
- [ ] **03.02** Reject stale/double lease release — source implementation, named regression, applicable runtime receipt.
- [ ] **03.03** Coalesce same-tensor concurrent acquisitions — source implementation, named regression, applicable runtime receipt.

### Original architecture / runtime — Original Architecture

- [ ] **04.01** Use actual immutable file-backed tensor bytes — source implementation, named regression, applicable runtime receipt.
- [ ] **04.02** Enforce transactional patch publication — source implementation, named regression, applicable runtime receipt.
- [ ] **04.03** Reconstruct base before patch reapply — source implementation, named regression, applicable runtime receipt.

### Expanded IDE / tools — TTS Engine

- [ ] **28.13** Expose agent tool safely — source implementation, named regression, applicable runtime receipt.
- [ ] **28.14** Test 100 repeated syntheses — source implementation, named regression, applicable runtime receipt.
- [ ] **28.15** Publish TTS acceptance — source implementation, named regression, applicable runtime receipt.

### Production release / services — CI, Stubs & Packaging

- [ ] **30.07** Enumerate linked native symbols — source implementation, named regression, applicable runtime receipt.
- [ ] **30.08** Identify reachable no-op stubs — source implementation, named regression, applicable runtime receipt.
- [ ] **30.09** Replace production placeholders — source implementation, named regression, applicable runtime receipt.

## Batch 191 — Kicker (15 actions)

### REAP / REAPSELF — GPU Entropy Decoder

- [ ] **10.01** Freeze CPU range-coder golden vectors — source implementation, named regression, applicable runtime receipt.
- [ ] **10.02** Validate Fenwick update arithmetic — source implementation, named regression, applicable runtime receipt.
- [ ] **10.03** Match Fenwick rescale threshold — source implementation, named regression, applicable runtime receipt.

### Deep2 / native compute — Deep2

- [ ] **02.07** Complete SSM causal convolution — source implementation, named regression, applicable runtime receipt.
- [ ] **02.08** Complete SSM recurrent update — source implementation, named regression, applicable runtime receipt.
- [ ] **02.09** Complete gated attention parity — source implementation, named regression, applicable runtime receipt.

### Original architecture / runtime — Tokenizer & Streaming

- [ ] **14.01** Parse tokenizer metadata safely — source implementation, named regression, applicable runtime receipt.
- [ ] **14.02** Validate vocabulary size — source implementation, named regression, applicable runtime receipt.
- [ ] **14.03** Preserve architecture special tokens — source implementation, named regression, applicable runtime receipt.

### Expanded IDE / tools — Expanded IDE

- [ ] **05.07** Run DAP launch/step/stop smoke — source implementation, named regression, applicable runtime receipt.
- [ ] **05.08** Verify browser HTTPS and DOM — source implementation, named regression, applicable runtime receipt.
- [ ] **05.09** Verify workspace indexing and file search — source implementation, named regression, applicable runtime receipt.

### Production release / services — Local API Server

- [ ] **16.07** Enforce concurrent request admission — source implementation, named regression, applicable runtime receipt.
- [ ] **16.08** Reject oversized payloads — source implementation, named regression, applicable runtime receipt.
- [ ] **16.09** Bound worker threads — source implementation, named regression, applicable runtime receipt.

## Batch 192 — Kicker (15 actions)

### REAP / REAPSELF — REAPSELF

- [ ] **01.01** Prove package-only reconstruction with original GGUF absent — source implementation, named regression, applicable runtime receipt.
- [ ] **01.02** Confirm RAW and ZERO codec byte parity — source implementation, named regression, applicable runtime receipt.
- [ ] **01.03** Confirm CONSTANT and REPEAT codec byte parity — source implementation, named regression, applicable runtime receipt.

### Deep2 / native compute — Vulkan Q4/Q6 GEMV

- [ ] **07.07** Bound shader dispatch dimensions — source implementation, named regression, applicable runtime receipt.
- [ ] **07.08** Reject zero-size dispatch — source implementation, named regression, applicable runtime receipt.
- [ ] **07.09** Test 5632-to-32000 lm_head geometry — source implementation, named regression, applicable runtime receipt.

### Beaconism / residency — Dual GPU Placement

- [ ] **11.01** Record exact physical GPU identities — source implementation, named regression, applicable runtime receipt.
- [ ] **11.02** Assign layers by available VRAM — source implementation, named regression, applicable runtime receipt.
- [ ] **11.03** Enforce per-device residency limits — source implementation, named regression, applicable runtime receipt.

### Expanded IDE / tools — Debug Adapter

- [ ] **19.07** Step out — source implementation, named regression, applicable runtime receipt.
- [ ] **19.08** Pause and continue — source implementation, named regression, applicable runtime receipt.
- [ ] **19.09** Inspect stack frames — source implementation, named regression, applicable runtime receipt.

### Production release / services — Colibri Provider

- [ ] **17.07** Handle malformed JSON chunks — source implementation, named regression, applicable runtime receipt.
- [ ] **17.08** Cancel in-flight request — source implementation, named regression, applicable runtime receipt.
- [ ] **17.09** Reconnect after transport loss — source implementation, named regression, applicable runtime receipt.

## Batch 193 — Kicker (15 actions)

### REAP / REAPSELF — REAP Model ROM

- [ ] **24.01** Version ROM format — source implementation, named regression, applicable runtime receipt.
- [ ] **24.02** Bind source model SHA — source implementation, named regression, applicable runtime receipt.
- [ ] **24.03** Enumerate stored tensors — source implementation, named regression, applicable runtime receipt.

### Deep2 / native compute — Architecture Support Matrix

- [ ] **15.07** Validate head count and GQA factors — source implementation, named regression, applicable runtime receipt.
- [ ] **15.08** Validate layer index bounds — source implementation, named regression, applicable runtime receipt.
- [ ] **15.09** Validate FFN dimensions — source implementation, named regression, applicable runtime receipt.

### Beaconism / residency — Runtime Hotpatching

- [ ] **27.01** Resolve original tensor by model SHA — source implementation, named regression, applicable runtime receipt.
- [ ] **27.02** Validate patch type — source implementation, named regression, applicable runtime receipt.
- [ ] **27.03** Validate patch range — source implementation, named regression, applicable runtime receipt.

### Original architecture / runtime — Universal Emulator

- [ ] **25.01** Define supported emulated targets — source implementation, named regression, applicable runtime receipt.
- [ ] **25.02** Load canonical emulator implementation — source implementation, named regression, applicable runtime receipt.
- [ ] **25.03** Implement memory address model — source implementation, named regression, applicable runtime receipt.

### Production release / services — Production Release

- [ ] **06.01** Parse-check release verification scripts — source implementation, named regression, applicable runtime receipt.
- [ ] **06.02** Reject certification without source SHA — source implementation, named regression, applicable runtime receipt.
- [ ] **06.03** Verify receipt-to-source identity — source implementation, named regression, applicable runtime receipt.

## Batch 194 — Kicker (15 actions)

### REAP / REAPSELF — Canonical Model Loader

- [ ] **26.01** Select GGUF path — source implementation, named regression, applicable runtime receipt.
- [ ] **26.02** Enumerate GGUF shards — source implementation, named regression, applicable runtime receipt.
- [ ] **26.03** Select REAP package — source implementation, named regression, applicable runtime receipt.

### Deep2 / native compute — CPU Reference Backend

- [ ] **12.07** Verify RoPE positions — source implementation, named regression, applicable runtime receipt.
- [ ] **12.08** Verify MoE router and expert GEMV — source implementation, named regression, applicable runtime receipt.
- [ ] **12.09** Verify SSM state updates — source implementation, named regression, applicable runtime receipt.

### Beaconism / residency — KV Cache & Sessions

- [ ] **13.01** Reset KV metadata on new request — source implementation, named regression, applicable runtime receipt.
- [ ] **13.02** Reject overflow at max position — source implementation, named regression, applicable runtime receipt.
- [ ] **13.03** Isolate concurrent session KV — source implementation, named regression, applicable runtime receipt.

### Original architecture / runtime — Configuration & Crypto

- [ ] **29.01** Define config schema/version — source implementation, named regression, applicable runtime receipt.
- [ ] **29.02** Load persisted settings — source implementation, named regression, applicable runtime receipt.
- [ ] **29.03** Apply environment overrides — source implementation, named regression, applicable runtime receipt.

### Expanded IDE / tools — Integrated Terminal

- [ ] **20.07** Report exact exit code — source implementation, named regression, applicable runtime receipt.
- [ ] **20.08** Support Unicode output — source implementation, named regression, applicable runtime receipt.
- [ ] **20.09** Cancel active command — source implementation, named regression, applicable runtime receipt.

## Batch 195 — Kicker (15 actions)

### Deep2 / native compute — SSM/Mamba Kernels

- [ ] **08.01** Discover SSM architecture in model metadata — source implementation, named regression, applicable runtime receipt.
- [ ] **08.02** Map input projection tensor shapes — source implementation, named regression, applicable runtime receipt.
- [ ] **08.03** Implement depthwise causal conv1d — source implementation, named regression, applicable runtime receipt.

### Beaconism / residency — Beaconism

- [ ] **03.10** Reject device-unsafe placement after quarantine — source implementation, named regression, applicable runtime receipt.
- [ ] **03.11** Recover only drained device generations — source implementation, named regression, applicable runtime receipt.
- [ ] **03.12** Track cross-GPU ownership and transfers — source implementation, named regression, applicable runtime receipt.

### Original architecture / runtime — Original Architecture

- [ ] **04.10** Connect native emulator execution — source implementation, named regression, applicable runtime receipt.
- [ ] **04.11** Verify MASM symbol ownership — source implementation, named regression, applicable runtime receipt.
- [ ] **04.12** Connect GPU tensor consumption — source implementation, named regression, applicable runtime receipt.

### Expanded IDE / tools — Agentic Runtime

- [ ] **18.07** Return exact process exit code — source implementation, named regression, applicable runtime receipt.
- [ ] **18.08** Apply tool-call timeout — source implementation, named regression, applicable runtime receipt.
- [ ] **18.09** Cancel spawned commands — source implementation, named regression, applicable runtime receipt.

### Production release / services — Performance, Soak & Certification

- [ ] **31.01** Record model loading cold time — source implementation, named regression, applicable runtime receipt.
- [ ] **31.02** Record REAPSELF package loading time — source implementation, named regression, applicable runtime receipt.
- [ ] **31.03** Measure cold prefill TPS — source implementation, named regression, applicable runtime receipt.

## Batch 196 — Kicker (15 actions)

### REAP / REAPSELF — GPU Entropy Decoder

- [ ] **10.10** Compare all entropy blocks to CPU — source implementation, named regression, applicable runtime receipt.
- [ ] **10.11** Investigate historical 563/566 failures — source implementation, named regression, applicable runtime receipt.
- [ ] **10.12** Prohibit silent CPU fallback in certified path — source implementation, named regression, applicable runtime receipt.

### Beaconism / residency — Dual GPU Placement

- [ ] **11.10** Rebalance after device loss — source implementation, named regression, applicable runtime receipt.
- [ ] **11.11** Verify single-GPU fallback quality — source implementation, named regression, applicable runtime receipt.
- [ ] **11.12** Run concurrent agent decode — source implementation, named regression, applicable runtime receipt.

### Original architecture / runtime — Tokenizer & Streaming

- [ ] **14.10** Prevent duplicate streamed bytes — source implementation, named regression, applicable runtime receipt.
- [ ] **14.11** Verify server/client stream agreement — source implementation, named regression, applicable runtime receipt.
- [ ] **14.12** Compare reference token IDs — source implementation, named regression, applicable runtime receipt.

### Expanded IDE / tools — ScreenPilot Vision

- [ ] **22.07** Support multi-monitor coordinates — source implementation, named regression, applicable runtime receipt.
- [ ] **22.08** Connect actual vision model — source implementation, named regression, applicable runtime receipt.
- [ ] **22.09** Generate structured observation — source implementation, named regression, applicable runtime receipt.

### Production release / services — CI, Stubs & Packaging

- [ ] **30.01** Record branch head SHA — source implementation, named regression, applicable runtime receipt.
- [ ] **30.02** Deduplicate redundant CI triggers — source implementation, named regression, applicable runtime receipt.
- [ ] **30.03** Compile clean Win32 Release — source implementation, named regression, applicable runtime receipt.

## Batch 197 — Kicker (15 actions)

### REAP / REAPSELF — REAPSELF

- [ ] **01.10** Bound transient scratch workspace — source implementation, named regression, applicable runtime receipt.
- [ ] **01.11** Enforce host-only Beaconism admission in memoryless mode — source implementation, named regression, applicable runtime receipt.
- [ ] **01.12** Release generation-qualified reservations on every exit — source implementation, named regression, applicable runtime receipt.

### Deep2 / native compute — Native MoE Stability

- [ ] **09.01** Validate expert count and active-expert metadata — source implementation, named regression, applicable runtime receipt.
- [ ] **09.02** Compare router top-k indices — source implementation, named regression, applicable runtime receipt.
- [ ] **09.03** Verify expert weight quantization — source implementation, named regression, applicable runtime receipt.

### Original architecture / runtime — Universal Emulator

- [ ] **25.10** Connect DAP debugger — source implementation, named regression, applicable runtime receipt.
- [ ] **25.11** Connect IDE view — source implementation, named regression, applicable runtime receipt.
- [ ] **25.12** Integrate ROM model loader — source implementation, named regression, applicable runtime receipt.

### Expanded IDE / tools — Sunshine Integration

- [ ] **23.07** Validate input routing — source implementation, named regression, applicable runtime receipt.
- [ ] **23.08** Constrain network exposure — source implementation, named regression, applicable runtime receipt.
- [ ] **23.09** Authenticate sessions — source implementation, named regression, applicable runtime receipt.

### Production release / services — Local API Server

- [ ] **16.01** Bind loopback server lifecycle — source implementation, named regression, applicable runtime receipt.
- [ ] **16.02** Implement model listing — source implementation, named regression, applicable runtime receipt.
- [ ] **16.03** Validate completion request JSON — source implementation, named regression, applicable runtime receipt.

## Batch 198 — Kicker (15 actions)

### REAP / REAPSELF — REAP Model ROM

- [ ] **24.10** Connect REAPSELF records — source implementation, named regression, applicable runtime receipt.
- [ ] **24.11** Connect Deep2 runtime — source implementation, named regression, applicable runtime receipt.
- [ ] **24.12** Support format migration — source implementation, named regression, applicable runtime receipt.

### Deep2 / native compute — Deep2

- [ ] **02.01** Capture CPU reference prefill logits — source implementation, named regression, applicable runtime receipt.
- [ ] **02.02** Capture native prefill logits — source implementation, named regression, applicable runtime receipt.
- [ ] **02.03** Report first-divergent token/op — source implementation, named regression, applicable runtime receipt.

### Beaconism / residency — Runtime Hotpatching

- [ ] **27.10** Invalidate GPU residency — source implementation, named regression, applicable runtime receipt.
- [ ] **27.11** Coordinate active requests — source implementation, named regression, applicable runtime receipt.
- [ ] **27.12** Reject stale model identity — source implementation, named regression, applicable runtime receipt.

### Expanded IDE / tools — Browser & WebView

- [ ] **21.07** Prevent cross-origin leakage — source implementation, named regression, applicable runtime receipt.
- [ ] **21.08** Cancel navigation — source implementation, named regression, applicable runtime receipt.
- [ ] **21.09** Handle offline mode — source implementation, named regression, applicable runtime receipt.

### Production release / services — Colibri Provider

- [ ] **17.01** Discover local provider endpoint — source implementation, named regression, applicable runtime receipt.
- [ ] **17.02** Validate model listing schema — source implementation, named regression, applicable runtime receipt.
- [ ] **17.03** Select provider model — source implementation, named regression, applicable runtime receipt.

## Batch 199 — Kicker (15 actions)

### REAP / REAPSELF — Canonical Model Loader

- [ ] **26.10** Request residency admission — source implementation, named regression, applicable runtime receipt.
- [ ] **26.11** Report progress — source implementation, named regression, applicable runtime receipt.
- [ ] **26.12** Support cancellation — source implementation, named regression, applicable runtime receipt.

### Deep2 / native compute — Vulkan Q4/Q6 GEMV

- [ ] **07.01** Enumerate R9700 and RX7800XT physical adapters — source implementation, named regression, applicable runtime receipt.
- [ ] **07.02** Verify PCI and vendor identity — source implementation, named regression, applicable runtime receipt.
- [ ] **07.03** Validate Q4_K packed block geometry — source implementation, named regression, applicable runtime receipt.

### Beaconism / residency — KV Cache & Sessions

- [ ] **13.10** Verify truncated-context policy — source implementation, named regression, applicable runtime receipt.
- [ ] **13.11** Verify dual-GPU KV owner — source implementation, named regression, applicable runtime receipt.
- [ ] **13.12** Test 100K-token metadata bounds — source implementation, named regression, applicable runtime receipt.

### Original architecture / runtime — Configuration & Crypto

- [ ] **29.10** Verify nonce uniqueness — source implementation, named regression, applicable runtime receipt.
- [ ] **29.11** Verify key lifecycle — source implementation, named regression, applicable runtime receipt.
- [ ] **29.12** Reject tampered encrypted package — source implementation, named regression, applicable runtime receipt.

### Production release / services — Production Release

- [ ] **06.10** Build independently reproducible package — source implementation, named regression, applicable runtime receipt.
- [ ] **06.11** Inventory shipping binary dependencies — source implementation, named regression, applicable runtime receipt.
- [ ] **06.12** Capture dual-GPU hardware receipts — source implementation, named regression, applicable runtime receipt.

## Batch 200 — Kicker (15 actions)

### REAP / REAPSELF — GPU Entropy Decoder

- [ ] **10.04** Verify initial range-code bytes — source implementation, named regression, applicable runtime receipt.
- [ ] **10.05** Verify cumulative model lookup — source implementation, named regression, applicable runtime receipt.
- [ ] **10.06** Verify bitstream termination — source implementation, named regression, applicable runtime receipt.

### Deep2 / native compute — Architecture Support Matrix

- [ ] **15.01** Identify supported dense GPT model — source implementation, named regression, applicable runtime receipt.
- [ ] **15.02** Identify Llama/Qwen attention — source implementation, named regression, applicable runtime receipt.
- [ ] **15.03** Identify Nemotron hybrid blocks — source implementation, named regression, applicable runtime receipt.

### Beaconism / residency — Beaconism

- [ ] **03.04** Preserve pinned residency through eviction — source implementation, named regression, applicable runtime receipt.
- [ ] **03.05** Bound prefetch queue and cancellation — source implementation, named regression, applicable runtime receipt.
- [ ] **03.06** Drain shutdown futures before destruction — source implementation, named regression, applicable runtime receipt.

### Original architecture / runtime — Original Architecture

- [ ] **04.04** Check patch toggle and removal rollback — source implementation, named regression, applicable runtime receipt.
- [ ] **04.05** Bound base-plus-patch-plus-staging memory — source implementation, named regression, applicable runtime receipt.
- [ ] **04.06** Resolve real native backend entrypoints — source implementation, named regression, applicable runtime receipt.

### Expanded IDE / tools — TTS Engine

- [ ] **28.07** Cancel synthesis — source implementation, named regression, applicable runtime receipt.
- [ ] **28.08** Reject empty text — source implementation, named regression, applicable runtime receipt.
- [ ] **28.09** Handle lost output device — source implementation, named regression, applicable runtime receipt.
