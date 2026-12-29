# Wave 22 — batches 221–240: integrated implementation and runtime acceptance

Production checkpoint `2827d86298c7b6a283bb3f3e9da2e726eb472249`. Ten primary plus ten kicker batches, 15 actions each, 300 distinct canonical IDs in this rotation across all 31 master families. Previous rotations already cover all 465 master IDs; do not treat this as 300 additional unique requirements or completed implementations. Five groups of three per batch, rotating the sixth ledger. Prefer missing implementation, first failing test, and actual integration over repeated planning.

## New source checkpoint

- #237 commit `4b09b40089181f5c2645372ca0df3210fcea8dd7`: combined saturating reservation totals including external VRAM, fail-closed external reservation-map insertion exceptions, budget-cap verification in accounting snapshots. Preserve tensor-only residentBytes() behavior. Seven added assertions cover combined accounting, budget reduction, complete drain and aggregate saturation. 17 checks queued; no execution PASS asserted. External owners still need wiring and physical fence-qualified retirement.
- #226 concurrent scheduler regression: latest inspected checks still queued. #198 generation-free completion migration and #200 elastic ownership require active caller audits. Independent consumer and dispatch identities remain necessary beyond block generations.
- #213/#223/#228 Deep2 scored routing and prompt changes remain draft; consolidate overlapping implementation paths and run real model execution. #218 ref-drift diagnostics are not an atomic merge lock.
- #190/#230/#231/#235/#239/#240 launcher/receipt changes require consolidation and actual interactive Windows testing. Do not substitute static PE checks or receipt verification for launching the application.
- #206 REAPSELF device-span ownership previously verified in upstream reconstruction region, GPU entropy parity and actual device-buffer consumers remain open.
- #215/#221/#222 release evidence overlap: require exact source, real build/test results and artifact integrity. No promotion solely from mergeability.

## Work allocation

- REAP / REAPSELF: 51 actions
- Deep2 / native compute: 51 actions
- Beaconism / residency: 51 actions
- Original architecture / runtime: 48 actions
- Expanded IDE / tools: 48 actions
- Production release / services: 51 actions

Each item: inspect production use site, implement missing behavior, run positive and negative regression, record exact source and raw output, execute physical model/device/GUI tests where applicable. Report blocked/fail truthfully. No checkbox is checked by this commit. Use the [465-target master](./31_batch_465_target_ledger_20261207.md), [36-subsystem definition](./36_subsystem_backend_definition_of_done_20261207.md), and [48-obligation Beaconism/backend matrix](./complete_ide_subsystem_and_backend_exit_matrix_20261207.md).

## Batch 221 — Primary (15 actions)

### REAP / REAPSELF — GPU Entropy Decoder

- [ ] **10.13** Reduce decoded host staging — active implementation, regression and applicable runtime evidence.
- [ ] **10.14** Verify GPU lease handoff — active implementation, regression and applicable runtime evidence.
- [ ] **10.15** Publish full-parity entropy receipt — active implementation, regression and applicable runtime evidence.

### Deep2 / native compute — Deep2

- [ ] **02.13** Sustain dual-GPU decoding without fallback — active implementation, regression and applicable runtime evidence.
- [ ] **02.14** Measure decode TPS and memory at fixed SHA — active implementation, regression and applicable runtime evidence.
- [ ] **02.15** Issue R19/R20 native runtime acceptance receipts — active implementation, regression and applicable runtime evidence.

### Beaconism / residency — Beaconism

- [ ] **03.13** Prove no memoryless host-to-GPU spill — active implementation, regression and applicable runtime evidence.
- [ ] **03.14** Stress concurrent session acquire/release — active implementation, regression and applicable runtime evidence.
- [ ] **03.15** Certify live R9700/RX7800XT memory bounds — active implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — Expanded IDE

- [ ] **05.13** Connect ScreenPilot vision inference — active implementation, regression and applicable runtime evidence.
- [ ] **05.14** Run repeated IDE cold-start and shutdown — active implementation, regression and applicable runtime evidence.
- [ ] **05.15** Certify editor+AI+agent E2E workflow — active implementation, regression and applicable runtime evidence.

### Production release / services — Production Release

- [ ] **06.13** Perform clean-machine installer smoke — active implementation, regression and applicable runtime evidence.
- [ ] **06.14** Freeze signed release manifest and hashes — active implementation, regression and applicable runtime evidence.
- [ ] **06.15** Publish only after all mandatory gates PASS — active implementation, regression and applicable runtime evidence.

## Batch 222 — Primary (15 actions)

### REAP / REAPSELF — REAPSELF

- [ ] **01.13** Verify package identity and L2 checksums — active implementation, regression and applicable runtime evidence.
- [ ] **01.14** Connect device-resident reconstruction to consumers — active implementation, regression and applicable runtime evidence.
- [ ] **01.15** Produce reproducible standalone REAPSELF certificate — active implementation, regression and applicable runtime evidence.

### Deep2 / native compute — SSM/Mamba Kernels

- [ ] **08.13** Test cancellation mid-scan — active implementation, regression and applicable runtime evidence.
- [ ] **08.14** Measure SSM throughput — active implementation, regression and applicable runtime evidence.
- [ ] **08.15** Publish SSM GPU certificate — active implementation, regression and applicable runtime evidence.

### Beaconism / residency — Dual GPU Placement

- [ ] **11.13** Measure dual-GPU throughput — active implementation, regression and applicable runtime evidence.
- [ ] **11.14** Measure transfer overhead — active implementation, regression and applicable runtime evidence.
- [ ] **11.15** Issue dual-GPU acceptance receipt — active implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Original Architecture

- [ ] **04.13** Verify CPU/GPU architecture parity — active implementation, regression and applicable runtime evidence.
- [ ] **04.14** Test source-independent runtime reload — active implementation, regression and applicable runtime evidence.
- [ ] **04.15** Produce original architecture runtime certificate — active implementation, regression and applicable runtime evidence.

### Production release / services — CI, Stubs & Packaging

- [ ] **30.13** Generate artifact SHA-256 manifest — active implementation, regression and applicable runtime evidence.
- [ ] **30.14** Perform clean checkout smoke — active implementation, regression and applicable runtime evidence.
- [ ] **30.15** Block promotion on missing evidence — active implementation, regression and applicable runtime evidence.

## Batch 223 — Primary (15 actions)

### REAP / REAPSELF — Canonical Model Loader

- [ ] **26.13** Handle clean unload — active implementation, regression and applicable runtime evidence.
- [ ] **26.14** Recover from bad package — active implementation, regression and applicable runtime evidence.
- [ ] **26.15** Publish loader support matrix — active implementation, regression and applicable runtime evidence.

### Deep2 / native compute — Native MoE Stability

- [ ] **09.13** Compare original/reduced coherent generation — active implementation, regression and applicable runtime evidence.
- [ ] **09.14** Run 1K-token MoE endurance — active implementation, regression and applicable runtime evidence.
- [ ] **09.15** Publish device-loss-free MoE receipt — active implementation, regression and applicable runtime evidence.

### Beaconism / residency — KV Cache & Sessions

- [ ] **13.13** Compare GPU/CPU cache parity — active implementation, regression and applicable runtime evidence.
- [ ] **13.14** Stress 1000 session reuses — active implementation, regression and applicable runtime evidence.
- [ ] **13.15** Publish KV lifecycle receipt — active implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Tokenizer & Streaming

- [ ] **14.13** Test troublesome model templates — active implementation, regression and applicable runtime evidence.
- [ ] **14.14** Run long Unicode generation — active implementation, regression and applicable runtime evidence.
- [ ] **14.15** Publish tokenizer acceptance — active implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — Debug Adapter

- [ ] **19.13** Restart debug session — active implementation, regression and applicable runtime evidence.
- [ ] **19.14** Clean stale debug resources — active implementation, regression and applicable runtime evidence.
- [ ] **19.15** Publish DAP integration receipt — active implementation, regression and applicable runtime evidence.

## Batch 224 — Primary (15 actions)

### Deep2 / native compute — Vulkan Q4/Q6 GEMV

- [ ] **07.13** Test async fence completion — active implementation, regression and applicable runtime evidence.
- [ ] **07.14** Benchmark warm/cold GPU decode — active implementation, regression and applicable runtime evidence.
- [ ] **07.15** Publish Q4/Q6 GPU parity receipt — active implementation, regression and applicable runtime evidence.

### Beaconism / residency — Runtime Hotpatching

- [ ] **27.13** Exercise concurrent patch attempts — active implementation, regression and applicable runtime evidence.
- [ ] **27.14** Remove archived no-op patch symbols — active implementation, regression and applicable runtime evidence.
- [ ] **27.15** Publish patch correctness receipt — active implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Universal Emulator

- [ ] **25.13** Handle unsupported target explicitly — active implementation, regression and applicable runtime evidence.
- [ ] **25.14** Test real representative workload — active implementation, regression and applicable runtime evidence.
- [ ] **25.15** Publish emulator certificate — active implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — Integrated Terminal

- [ ] **20.13** Reopen terminal session — active implementation, regression and applicable runtime evidence.
- [ ] **20.14** Stress repeated command execution — active implementation, regression and applicable runtime evidence.
- [ ] **20.15** Publish terminal acceptance — active implementation, regression and applicable runtime evidence.

### Production release / services — Performance, Soak & Certification

- [ ] **31.13** Run cancellation/device-loss storm — active implementation, regression and applicable runtime evidence.
- [ ] **31.14** Verify source-bound all-green receipts — active implementation, regression and applicable runtime evidence.
- [ ] **31.15** Freeze signed production certificate — active implementation, regression and applicable runtime evidence.

## Batch 225 — Primary (15 actions)

### REAP / REAPSELF — REAP Model ROM

- [ ] **24.13** Prove exact reconstruction where promised — active implementation, regression and applicable runtime evidence.
- [ ] **24.14** Test memory-bounded ROM decode — active implementation, regression and applicable runtime evidence.
- [ ] **24.15** Publish ROM certification — active implementation, regression and applicable runtime evidence.

### Beaconism / residency — Beaconism

- [ ] **03.10** Reject device-unsafe placement after quarantine — active implementation, regression and applicable runtime evidence.
- [ ] **03.11** Recover only drained device generations — active implementation, regression and applicable runtime evidence.
- [ ] **03.12** Track cross-GPU ownership and transfers — active implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Configuration & Crypto

- [ ] **29.13** Detect embedded secrets — active implementation, regression and applicable runtime evidence.
- [ ] **29.14** Validate dependency provenance — active implementation, regression and applicable runtime evidence.
- [ ] **29.15** Publish config and security receipts — active implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — Agentic Runtime

- [ ] **18.13** Test repeated tool-failure recovery — active implementation, regression and applicable runtime evidence.
- [ ] **18.14** Benchmark cold and warm runs — active implementation, regression and applicable runtime evidence.
- [ ] **18.15** Publish agent reliability receipt — active implementation, regression and applicable runtime evidence.

### Production release / services — Local API Server

- [ ] **16.13** Handle request timeouts — active implementation, regression and applicable runtime evidence.
- [ ] **16.14** Run sustained 100-client test — active implementation, regression and applicable runtime evidence.
- [ ] **16.15** Publish server compatibility receipt — active implementation, regression and applicable runtime evidence.

## Batch 226 — Primary (15 actions)

### REAP / REAPSELF — GPU Entropy Decoder

- [ ] **10.10** Compare all entropy blocks to CPU — active implementation, regression and applicable runtime evidence.
- [ ] **10.11** Investigate historical 563/566 failures — active implementation, regression and applicable runtime evidence.
- [ ] **10.12** Prohibit silent CPU fallback in certified path — active implementation, regression and applicable runtime evidence.

### Deep2 / native compute — CPU Reference Backend

- [ ] **12.13** Detect nonfinite logits — active implementation, regression and applicable runtime evidence.
- [ ] **12.14** Check CPU fallback ownership — active implementation, regression and applicable runtime evidence.
- [ ] **12.15** Publish scalar reference hash — active implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Original Architecture

- [ ] **04.10** Connect native emulator execution — active implementation, regression and applicable runtime evidence.
- [ ] **04.11** Verify MASM symbol ownership — active implementation, regression and applicable runtime evidence.
- [ ] **04.12** Connect GPU tensor consumption — active implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — ScreenPilot Vision

- [ ] **22.13** Cancel in-progress action — active implementation, regression and applicable runtime evidence.
- [ ] **22.14** Stress see-reason-act loop — active implementation, regression and applicable runtime evidence.
- [ ] **22.15** Publish visual inference E2E receipt — active implementation, regression and applicable runtime evidence.

### Production release / services — Colibri Provider

- [ ] **17.13** Integrate agent execution — active implementation, regression and applicable runtime evidence.
- [ ] **17.14** Record provider fallback reason — active implementation, regression and applicable runtime evidence.
- [ ] **17.15** Publish Colibri E2E receipt — active implementation, regression and applicable runtime evidence.

## Batch 227 — Primary (15 actions)

### REAP / REAPSELF — REAPSELF

- [ ] **01.10** Bound transient scratch workspace — active implementation, regression and applicable runtime evidence.
- [ ] **01.11** Enforce host-only Beaconism admission in memoryless mode — active implementation, regression and applicable runtime evidence.
- [ ] **01.12** Release generation-qualified reservations on every exit — active implementation, regression and applicable runtime evidence.

### Deep2 / native compute — Architecture Support Matrix

- [ ] **15.13** Compare Vulkan logits — active implementation, regression and applicable runtime evidence.
- [ ] **15.14** Record per-family limitations — active implementation, regression and applicable runtime evidence.
- [ ] **15.15** Publish architecture support matrix — active implementation, regression and applicable runtime evidence.

### Beaconism / residency — Dual GPU Placement

- [ ] **11.10** Rebalance after device loss — active implementation, regression and applicable runtime evidence.
- [ ] **11.11** Verify single-GPU fallback quality — active implementation, regression and applicable runtime evidence.
- [ ] **11.12** Run concurrent agent decode — active implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — Sunshine Integration

- [ ] **23.13** Test Windows runtime lifecycle — active implementation, regression and applicable runtime evidence.
- [ ] **23.14** Package required components — active implementation, regression and applicable runtime evidence.
- [ ] **23.15** Publish Sunshine acceptance — active implementation, regression and applicable runtime evidence.

### Production release / services — Production Release

- [ ] **06.10** Build independently reproducible package — active implementation, regression and applicable runtime evidence.
- [ ] **06.11** Inventory shipping binary dependencies — active implementation, regression and applicable runtime evidence.
- [ ] **06.12** Capture dual-GPU hardware receipts — active implementation, regression and applicable runtime evidence.

## Batch 228 — Primary (15 actions)

### REAP / REAPSELF — Canonical Model Loader

- [ ] **26.10** Request residency admission — active implementation, regression and applicable runtime evidence.
- [ ] **26.11** Report progress — active implementation, regression and applicable runtime evidence.
- [ ] **26.12** Support cancellation — active implementation, regression and applicable runtime evidence.

### Deep2 / native compute — Deep2

- [ ] **02.10** Enable safe native Vulkan MoE routing — active implementation, regression and applicable runtime evidence.
- [ ] **02.11** Prove persistent KV read/write ownership — active implementation, regression and applicable runtime evidence.
- [ ] **02.12** Verify multistep prefill-to-decode parity — active implementation, regression and applicable runtime evidence.

### Beaconism / residency — KV Cache & Sessions

- [ ] **13.10** Verify truncated-context policy — active implementation, regression and applicable runtime evidence.
- [ ] **13.11** Verify dual-GPU KV owner — active implementation, regression and applicable runtime evidence.
- [ ] **13.12** Test 100K-token metadata bounds — active implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Tokenizer & Streaming

- [ ] **14.10** Prevent duplicate streamed bytes — active implementation, regression and applicable runtime evidence.
- [ ] **14.11** Verify server/client stream agreement — active implementation, regression and applicable runtime evidence.
- [ ] **14.12** Compare reference token IDs — active implementation, regression and applicable runtime evidence.

### Production release / services — CI, Stubs & Packaging

- [ ] **30.10** Exclude archived reference objects — active implementation, regression and applicable runtime evidence.
- [ ] **30.11** Inventory runtime dependencies — active implementation, regression and applicable runtime evidence.
- [ ] **30.12** Build portable artifact — active implementation, regression and applicable runtime evidence.

## Batch 229 — Primary (15 actions)

### REAP / REAPSELF — REAP Model ROM

- [ ] **24.10** Connect REAPSELF records — active implementation, regression and applicable runtime evidence.
- [ ] **24.11** Connect Deep2 runtime — active implementation, regression and applicable runtime evidence.
- [ ] **24.12** Support format migration — active implementation, regression and applicable runtime evidence.

### Deep2 / native compute — SSM/Mamba Kernels

- [ ] **08.10** Synchronize SSM buffers with KV path — active implementation, regression and applicable runtime evidence.
- [ ] **08.11** Compare CPU and GPU SSM outputs — active implementation, regression and applicable runtime evidence.
- [ ] **08.12** Test two concurrent SSM sessions — active implementation, regression and applicable runtime evidence.

### Beaconism / residency — Runtime Hotpatching

- [ ] **27.10** Invalidate GPU residency — active implementation, regression and applicable runtime evidence.
- [ ] **27.11** Coordinate active requests — active implementation, regression and applicable runtime evidence.
- [ ] **27.12** Reject stale model identity — active implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Universal Emulator

- [ ] **25.10** Connect DAP debugger — active implementation, regression and applicable runtime evidence.
- [ ] **25.11** Connect IDE view — active implementation, regression and applicable runtime evidence.
- [ ] **25.12** Integrate ROM model loader — active implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — Browser & WebView

- [ ] **21.13** Observe WebView dependency packaging — active implementation, regression and applicable runtime evidence.
- [ ] **21.14** Test repeated open/close — active implementation, regression and applicable runtime evidence.
- [ ] **21.15** Publish browser acceptance — active implementation, regression and applicable runtime evidence.

## Batch 230 — Primary (15 actions)

### Deep2 / native compute — Native MoE Stability

- [ ] **09.10** Free stale command buffers — active implementation, regression and applicable runtime evidence.
- [ ] **09.11** Recompute state after fallback — active implementation, regression and applicable runtime evidence.
- [ ] **09.12** Test 24/128 expert reduction semantics — active implementation, regression and applicable runtime evidence.

### Beaconism / residency — Beaconism

- [ ] **03.07** Verify reentrant observer callbacks — active implementation, regression and applicable runtime evidence.
- [ ] **03.08** Account RAM alignment and mapped bytes — active implementation, regression and applicable runtime evidence.
- [ ] **03.09** Account external GPU reservations — active implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Configuration & Crypto

- [ ] **29.10** Verify nonce uniqueness — active implementation, regression and applicable runtime evidence.
- [ ] **29.11** Verify key lifecycle — active implementation, regression and applicable runtime evidence.
- [ ] **29.12** Reject tampered encrypted package — active implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — TTS Engine

- [ ] **28.13** Expose agent tool safely — active implementation, regression and applicable runtime evidence.
- [ ] **28.14** Test 100 repeated syntheses — active implementation, regression and applicable runtime evidence.
- [ ] **28.15** Publish TTS acceptance — active implementation, regression and applicable runtime evidence.

### Production release / services — Performance, Soak & Certification

- [ ] **31.10** Run R9700-only endurance — active implementation, regression and applicable runtime evidence.
- [ ] **31.11** Run RX7800XT-only endurance — active implementation, regression and applicable runtime evidence.
- [ ] **31.12** Run dual-GPU endurance — active implementation, regression and applicable runtime evidence.

## Batch 231 — Kicker (15 actions)

### REAP / REAPSELF — GPU Entropy Decoder

- [ ] **10.07** Validate GPU block offsets — active implementation, regression and applicable runtime evidence.
- [ ] **10.08** Reject truncated block transfer — active implementation, regression and applicable runtime evidence.
- [ ] **10.09** Handle GPU decoder cancellation — active implementation, regression and applicable runtime evidence.

### Beaconism / residency — Dual GPU Placement

- [ ] **11.07** Track command-buffer ownership — active implementation, regression and applicable runtime evidence.
- [ ] **11.08** Test draft/target split — active implementation, regression and applicable runtime evidence.
- [ ] **11.09** Test device-specific quarantine — active implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Original Architecture

- [ ] **04.07** Exclude archived linker stubs — active implementation, regression and applicable runtime evidence.
- [ ] **04.08** Validate model architecture metadata — active implementation, regression and applicable runtime evidence.
- [ ] **04.09** Connect canonical REAP ROM loader — active implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — Expanded IDE

- [ ] **05.10** Verify model selector and backend discovery — active implementation, regression and applicable runtime evidence.
- [ ] **05.11** Verify agent tool permissions and cancellation — active implementation, regression and applicable runtime evidence.
- [ ] **05.12** Connect Sunshine lifecycle to IDE — active implementation, regression and applicable runtime evidence.

### Production release / services — Local API Server

- [ ] **16.10** Provide model load/unload feedback — active implementation, regression and applicable runtime evidence.
- [ ] **16.11** Enforce authentication on exposed ports — active implementation, regression and applicable runtime evidence.
- [ ] **16.12** Validate tool-call responses — active implementation, regression and applicable runtime evidence.

## Batch 232 — Kicker (15 actions)

### REAP / REAPSELF — REAPSELF

- [ ] **01.07** Prove range-entropy decoder exactness — active implementation, regression and applicable runtime evidence.
- [ ] **01.08** Verify GPU Fenwick decoder against CPU on every record — active implementation, regression and applicable runtime evidence.
- [ ] **01.09** Reject corrupt record before output publication — active implementation, regression and applicable runtime evidence.

### Deep2 / native compute — Vulkan Q4/Q6 GEMV

- [ ] **07.10** Isolate first divergent reduction op — active implementation, regression and applicable runtime evidence.
- [ ] **07.11** Validate accumulator precision — active implementation, regression and applicable runtime evidence.
- [ ] **07.12** Test descriptor lifetime across dispatch — active implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Tokenizer & Streaming

- [ ] **14.07** Reject invalid continuation bytes — active implementation, regression and applicable runtime evidence.
- [ ] **14.08** Handle cancellation mid-codepoint — active implementation, regression and applicable runtime evidence.
- [ ] **14.09** Apply EOS and stop sequences — active implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — Debug Adapter

- [ ] **19.10** Inspect variables and threads — active implementation, regression and applicable runtime evidence.
- [ ] **19.11** Capture debugger stdout/stderr — active implementation, regression and applicable runtime evidence.
- [ ] **19.12** Propagate target exit status — active implementation, regression and applicable runtime evidence.

### Production release / services — Colibri Provider

- [ ] **17.10** Enforce timeout — active implementation, regression and applicable runtime evidence.
- [ ] **17.11** Prevent duplicate emitted tokens — active implementation, regression and applicable runtime evidence.
- [ ] **17.12** Expose provider health to UI — active implementation, regression and applicable runtime evidence.

## Batch 233 — Kicker (15 actions)

### REAP / REAPSELF — Canonical Model Loader

- [ ] **26.07** Validate tokenizer compatibility — active implementation, regression and applicable runtime evidence.
- [ ] **26.08** Determine architecture — active implementation, regression and applicable runtime evidence.
- [ ] **26.09** Choose CPU/Vulkan backend — active implementation, regression and applicable runtime evidence.

### Deep2 / native compute — CPU Reference Backend

- [ ] **12.10** Verify entropy decode reference — active implementation, regression and applicable runtime evidence.
- [ ] **12.11** Verify tokenizer encode/decode — active implementation, regression and applicable runtime evidence.
- [ ] **12.12** Measure thread scaling — active implementation, regression and applicable runtime evidence.

### Beaconism / residency — KV Cache & Sessions

- [ ] **13.07** Test cache layout across GQA heads — active implementation, regression and applicable runtime evidence.
- [ ] **13.08** Handle cancellation cleanup — active implementation, regression and applicable runtime evidence.
- [ ] **13.09** Handle unload/reload cleanup — active implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — Integrated Terminal

- [ ] **20.10** Terminate orphan child — active implementation, regression and applicable runtime evidence.
- [ ] **20.11** Resize terminal viewport — active implementation, regression and applicable runtime evidence.
- [ ] **20.12** Select shell profile — active implementation, regression and applicable runtime evidence.

### Production release / services — Production Release

- [ ] **06.07** Build Win32 native Release cleanly — active implementation, regression and applicable runtime evidence.
- [ ] **06.08** Build Linux reference closure targets — active implementation, regression and applicable runtime evidence.
- [ ] **06.09** Detect unresolved symbols and no-op stubs — active implementation, regression and applicable runtime evidence.

## Batch 234 — Kicker (15 actions)

### REAP / REAPSELF — REAP Model ROM

- [ ] **24.07** Reject corrupt ROM input — active implementation, regression and applicable runtime evidence.
- [ ] **24.08** Support stream-only ROM loader — active implementation, regression and applicable runtime evidence.
- [ ] **24.09** Map ROM architecture — active implementation, regression and applicable runtime evidence.

### Deep2 / native compute — Architecture Support Matrix

- [ ] **15.10** Reject unsupported metadata explicitly — active implementation, regression and applicable runtime evidence.
- [ ] **15.11** Load known reference prompts — active implementation, regression and applicable runtime evidence.
- [ ] **15.12** Compare CPU logits — active implementation, regression and applicable runtime evidence.

### Beaconism / residency — Runtime Hotpatching

- [ ] **27.07** Reconstruct immutable base — active implementation, regression and applicable runtime evidence.
- [ ] **27.08** Avoid patch ordering drift — active implementation, regression and applicable runtime evidence.
- [ ] **27.09** Invalidate CPU cache — active implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Universal Emulator

- [ ] **25.07** Validate resource bounds — active implementation, regression and applicable runtime evidence.
- [ ] **25.08** Test deterministic execution — active implementation, regression and applicable runtime evidence.
- [ ] **25.09** Expose step/run/pause API — active implementation, regression and applicable runtime evidence.

### Production release / services — CI, Stubs & Packaging

- [ ] **30.07** Enumerate linked native symbols — active implementation, regression and applicable runtime evidence.
- [ ] **30.08** Identify reachable no-op stubs — active implementation, regression and applicable runtime evidence.
- [ ] **30.09** Replace production placeholders — active implementation, regression and applicable runtime evidence.

## Batch 235 — Kicker (15 actions)

### REAP / REAPSELF — GPU Entropy Decoder

- [ ] **10.01** Freeze CPU range-coder golden vectors — active implementation, regression and applicable runtime evidence.
- [ ] **10.02** Validate Fenwick update arithmetic — active implementation, regression and applicable runtime evidence.
- [ ] **10.03** Match Fenwick rescale threshold — active implementation, regression and applicable runtime evidence.

### Deep2 / native compute — Deep2

- [ ] **02.07** Complete SSM causal convolution — active implementation, regression and applicable runtime evidence.
- [ ] **02.08** Complete SSM recurrent update — active implementation, regression and applicable runtime evidence.
- [ ] **02.09** Complete gated attention parity — active implementation, regression and applicable runtime evidence.

### Beaconism / residency — Beaconism

- [ ] **03.01** Enforce generation-qualified admission/release — active implementation, regression and applicable runtime evidence.
- [ ] **03.02** Reject stale/double lease release — active implementation, regression and applicable runtime evidence.
- [ ] **03.03** Coalesce same-tensor concurrent acquisitions — active implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Configuration & Crypto

- [ ] **29.07** Validate server endpoints — active implementation, regression and applicable runtime evidence.
- [ ] **29.08** Migrate old configuration — active implementation, regression and applicable runtime evidence.
- [ ] **29.09** Inventory Carmilla cipher algorithm — active implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — Agentic Runtime

- [ ] **18.10** Prevent stale result reuse — active implementation, regression and applicable runtime evidence.
- [ ] **18.11** Support workspace file operations — active implementation, regression and applicable runtime evidence.
- [ ] **18.12** Support browser and debugger tools — active implementation, regression and applicable runtime evidence.

## Batch 236 — Kicker (15 actions)

### Deep2 / native compute — SSM/Mamba Kernels

- [ ] **08.07** Reject state dimension overflow — active implementation, regression and applicable runtime evidence.
- [ ] **08.08** Support chunked prefill — active implementation, regression and applicable runtime evidence.
- [ ] **08.09** Support token-by-token decode — active implementation, regression and applicable runtime evidence.

### Beaconism / residency — Dual GPU Placement

- [ ] **11.01** Record exact physical GPU identities — active implementation, regression and applicable runtime evidence.
- [ ] **11.02** Assign layers by available VRAM — active implementation, regression and applicable runtime evidence.
- [ ] **11.03** Enforce per-device residency limits — active implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Original Architecture

- [ ] **04.01** Use actual immutable file-backed tensor bytes — active implementation, regression and applicable runtime evidence.
- [ ] **04.02** Enforce transactional patch publication — active implementation, regression and applicable runtime evidence.
- [ ] **04.03** Reconstruct base before patch reapply — active implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — ScreenPilot Vision

- [ ] **22.10** Plan bounded actions — active implementation, regression and applicable runtime evidence.
- [ ] **22.11** Validate mouse coordinates — active implementation, regression and applicable runtime evidence.
- [ ] **22.12** Validate keyboard action policy — active implementation, regression and applicable runtime evidence.

### Production release / services — Performance, Soak & Certification

- [ ] **31.07** Record GPU submissions per token — active implementation, regression and applicable runtime evidence.
- [ ] **31.08** Measure cache hit ratio — active implementation, regression and applicable runtime evidence.
- [ ] **31.09** Measure reconstruction throughput — active implementation, regression and applicable runtime evidence.

## Batch 237 — Kicker (15 actions)

### REAP / REAPSELF — REAPSELF

- [ ] **01.01** Prove package-only reconstruction with original GGUF absent — active implementation, regression and applicable runtime evidence.
- [ ] **01.02** Confirm RAW and ZERO codec byte parity — active implementation, regression and applicable runtime evidence.
- [ ] **01.03** Confirm CONSTANT and REPEAT codec byte parity — active implementation, regression and applicable runtime evidence.

### Beaconism / residency — KV Cache & Sessions

- [ ] **13.01** Reset KV metadata on new request — active implementation, regression and applicable runtime evidence.
- [ ] **13.02** Reject overflow at max position — active implementation, regression and applicable runtime evidence.
- [ ] **13.03** Isolate concurrent session KV — active implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Tokenizer & Streaming

- [ ] **14.01** Parse tokenizer metadata safely — active implementation, regression and applicable runtime evidence.
- [ ] **14.02** Validate vocabulary size — active implementation, regression and applicable runtime evidence.
- [ ] **14.03** Preserve architecture special tokens — active implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — Sunshine Integration

- [ ] **23.10** Handle reconnect — active implementation, regression and applicable runtime evidence.
- [ ] **23.11** Handle display resolution change — active implementation, regression and applicable runtime evidence.
- [ ] **23.12** Handle encoder failure — active implementation, regression and applicable runtime evidence.

### Production release / services — Local API Server

- [ ] **16.07** Enforce concurrent request admission — active implementation, regression and applicable runtime evidence.
- [ ] **16.08** Reject oversized payloads — active implementation, regression and applicable runtime evidence.
- [ ] **16.09** Bound worker threads — active implementation, regression and applicable runtime evidence.

## Batch 238 — Kicker (15 actions)

### REAP / REAPSELF — Canonical Model Loader

- [ ] **26.01** Select GGUF path — active implementation, regression and applicable runtime evidence.
- [ ] **26.02** Enumerate GGUF shards — active implementation, regression and applicable runtime evidence.
- [ ] **26.03** Select REAP package — active implementation, regression and applicable runtime evidence.

### Deep2 / native compute — Native MoE Stability

- [ ] **09.07** Synchronize expert output reduction — active implementation, regression and applicable runtime evidence.
- [ ] **09.08** Recover from injected device loss — active implementation, regression and applicable runtime evidence.
- [ ] **09.09** Quarantine only failing GPU — active implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Universal Emulator

- [ ] **25.01** Define supported emulated targets — active implementation, regression and applicable runtime evidence.
- [ ] **25.02** Load canonical emulator implementation — active implementation, regression and applicable runtime evidence.
- [ ] **25.03** Implement memory address model — active implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — Browser & WebView

- [ ] **21.10** Dispose navigation callbacks — active implementation, regression and applicable runtime evidence.
- [ ] **21.11** Isolate browser sessions — active implementation, regression and applicable runtime evidence.
- [ ] **21.12** Invoke browser agent tool — active implementation, regression and applicable runtime evidence.

### Production release / services — Colibri Provider

- [ ] **17.07** Handle malformed JSON chunks — active implementation, regression and applicable runtime evidence.
- [ ] **17.08** Cancel in-flight request — active implementation, regression and applicable runtime evidence.
- [ ] **17.09** Reconnect after transport loss — active implementation, regression and applicable runtime evidence.

## Batch 239 — Kicker (15 actions)

### REAP / REAPSELF — REAP Model ROM

- [ ] **24.01** Version ROM format — active implementation, regression and applicable runtime evidence.
- [ ] **24.02** Bind source model SHA — active implementation, regression and applicable runtime evidence.
- [ ] **24.03** Enumerate stored tensors — active implementation, regression and applicable runtime evidence.

### Deep2 / native compute — Vulkan Q4/Q6 GEMV

- [ ] **07.07** Bound shader dispatch dimensions — active implementation, regression and applicable runtime evidence.
- [ ] **07.08** Reject zero-size dispatch — active implementation, regression and applicable runtime evidence.
- [ ] **07.09** Test 5632-to-32000 lm_head geometry — active implementation, regression and applicable runtime evidence.

### Beaconism / residency — Runtime Hotpatching

- [ ] **27.01** Resolve original tensor by model SHA — active implementation, regression and applicable runtime evidence.
- [ ] **27.02** Validate patch type — active implementation, regression and applicable runtime evidence.
- [ ] **27.03** Validate patch range — active implementation, regression and applicable runtime evidence.

### Expanded IDE / tools — TTS Engine

- [ ] **28.10** Recover after TTS failure — active implementation, regression and applicable runtime evidence.
- [ ] **28.11** Release audio buffers — active implementation, regression and applicable runtime evidence.
- [ ] **28.12** Expose IDE UI control — active implementation, regression and applicable runtime evidence.

### Production release / services — Production Release

- [ ] **06.01** Parse-check release verification scripts — active implementation, regression and applicable runtime evidence.
- [ ] **06.02** Reject certification without source SHA — active implementation, regression and applicable runtime evidence.
- [ ] **06.03** Verify receipt-to-source identity — active implementation, regression and applicable runtime evidence.

## Batch 240 — Kicker (15 actions)

### REAP / REAPSELF — GPU Entropy Decoder

- [ ] **10.04** Verify initial range-code bytes — active implementation, regression and applicable runtime evidence.
- [ ] **10.05** Verify cumulative model lookup — active implementation, regression and applicable runtime evidence.
- [ ] **10.06** Verify bitstream termination — active implementation, regression and applicable runtime evidence.

### Deep2 / native compute — CPU Reference Backend

- [ ] **12.07** Verify RoPE positions — active implementation, regression and applicable runtime evidence.
- [ ] **12.08** Verify MoE router and expert GEMV — active implementation, regression and applicable runtime evidence.
- [ ] **12.09** Verify SSM state updates — active implementation, regression and applicable runtime evidence.

### Beaconism / residency — Beaconism

- [ ] **03.04** Preserve pinned residency through eviction — active implementation, regression and applicable runtime evidence.
- [ ] **03.05** Bound prefetch queue and cancellation — active implementation, regression and applicable runtime evidence.
- [ ] **03.06** Drain shutdown futures before destruction — active implementation, regression and applicable runtime evidence.

### Original architecture / runtime — Configuration & Crypto

- [ ] **29.01** Define config schema/version — active implementation, regression and applicable runtime evidence.
- [ ] **29.02** Load persisted settings — active implementation, regression and applicable runtime evidence.
- [ ] **29.03** Apply environment overrides — active implementation, regression and applicable runtime evidence.

### Production release / services — CI, Stubs & Packaging

- [ ] **30.01** Record branch head SHA — active implementation, regression and applicable runtime evidence.
- [ ] **30.02** Deduplicate redundant CI triggers — active implementation, regression and applicable runtime evidence.
- [ ] **30.03** Compile clean Win32 Release — active implementation, regression and applicable runtime evidence.
