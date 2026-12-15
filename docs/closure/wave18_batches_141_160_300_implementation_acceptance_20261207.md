# Wave 18 — batches 141–160: integrated implementation and acceptance

Pinned production checkpoint: `55b6e6d729939e387f2d56236b7b6da9a60b879e`. 10 primary + 10 kicker batches; 300 distinct canonical master IDs across 31 master batches, not 300 new unique requirements or completed features. The [465-target master](./31_batch_465_target_ledger_20261207.md), [36-subsystem definition](./36_subsystem_backend_definition_of_done_20261207.md), and [48-obligation Beaconism/backend matrix](./complete_ide_subsystem_and_backend_exit_matrix_20261207.md) remain authoritative.

## Concrete integration checkpoint

- #203 reconciled at `a28a9f3ce5bdd4bfb6801fc00bc45c8739e01db0` (25 newer production commits preserved): atomic editor saves, profile isolation and original launcher compatibility source/tests. Interactive Windows launch still unverified.
- #206 reconciled at `e5df9caf38139f2da9609b9fd2d11b703ce51a91` (10 newer production commits preserved): REAPSELF GPU lease ownership, rollback and device-span geometry. Native CTest, AMD entropy parity and actual direct device consumption still unverified.
- #190/#200 were mergeable at checkpoint; do not confuse mergeability with merged or tested. #187 non-mergeable. Resolve only actual unique source changes; no force pushes. Run current integrated tests and retain raw results. Never infer GPU or GUI success from static contracts.

## Work allocation

- REAP / REAPSELF: 48
- Deep2 / native compute: 51
- Beaconism / residency: 51
- Original architecture / runtime: 51
- Expanded IDE / tools: 51
- Production release / services: 48

Each batch selects five ledgers, three actions each. Rotating omission distributes work; prior rotations have already scheduled all 465 IDs. Prioritize real implementation gaps and verify evidence before rechecks. For each item identify production use site, implement missing behavior, execute positive and negative regression, record exact SHA and runtime artifacts; mark blocked explicitly if required hardware or desktop unavailable.

## Batch 141 — Primary (15 actions)

### REAP / REAPSELF — REAPSELF

- [ ] **01.13** Verify package identity and L2 checksums — evidence: byte-exact codec/reconstruction and source-independent package inference.
- [ ] **01.14** Connect device-resident reconstruction to consumers — evidence: byte-exact codec/reconstruction and source-independent package inference.
- [ ] **01.15** Produce reproducible standalone REAPSELF certificate — evidence: byte-exact codec/reconstruction and source-independent package inference.

### Deep2 / native compute — Deep2

- [ ] **02.13** Sustain dual-GPU decoding without fallback — evidence: native logits and coherent sustained model execution.
- [ ] **02.14** Measure decode TPS and memory at fixed SHA — evidence: native logits and coherent sustained model execution.
- [ ] **02.15** Issue R19/R20 native runtime acceptance receipts — evidence: native logits and coherent sustained model execution.

### Beaconism / residency — Beaconism

- [ ] **03.13** Prove no memoryless host-to-GPU spill — evidence: generation-qualified lifetime, accounting and measured device residency.
- [ ] **03.14** Stress concurrent session acquire/release — evidence: generation-qualified lifetime, accounting and measured device residency.
- [ ] **03.15** Certify live R9700/RX7800XT memory bounds — evidence: generation-qualified lifetime, accounting and measured device residency.

### Original architecture / runtime — Original Architecture

- [ ] **04.13** Verify CPU/GPU architecture parity — evidence: actual historical launcher and native execution.
- [ ] **04.14** Test source-independent runtime reload — evidence: actual historical launcher and native execution.
- [ ] **04.15** Produce original architecture runtime certificate — evidence: actual historical launcher and native execution.

### Expanded IDE / tools — Expanded IDE

- [ ] **05.13** Connect ScreenPilot vision inference — evidence: functional editor-to-agent-to-build workflow.
- [ ] **05.14** Run repeated IDE cold-start and shutdown — evidence: functional editor-to-agent-to-build workflow.
- [ ] **05.15** Certify editor+AI+agent E2E workflow — evidence: functional editor-to-agent-to-build workflow.

## Batch 142 — Primary (15 actions)

### Deep2 / native compute — SSM/Mamba Kernels

- [ ] **08.13** Test cancellation mid-scan — evidence: convolution and recurrent-state CPU/GPU comparison.
- [ ] **08.14** Measure SSM throughput — evidence: convolution and recurrent-state CPU/GPU comparison.
- [ ] **08.15** Publish SSM GPU certificate — evidence: convolution and recurrent-state CPU/GPU comparison.

### Beaconism / residency — Dual GPU Placement

- [ ] **11.13** Measure dual-GPU throughput — evidence: physical device IDs, contiguous placement and ownership traces.
- [ ] **11.14** Measure transfer overhead — evidence: physical device IDs, contiguous placement and ownership traces.
- [ ] **11.15** Issue dual-GPU acceptance receipt — evidence: physical device IDs, contiguous placement and ownership traces.

### Original architecture / runtime — Universal Emulator

- [ ] **25.13** Handle unsupported target explicitly — evidence: deterministic emulator execution.
- [ ] **25.14** Test real representative workload — evidence: deterministic emulator execution.
- [ ] **25.15** Publish emulator certificate — evidence: deterministic emulator execution.

### Expanded IDE / tools — Debug Adapter

- [ ] **19.13** Restart debug session — evidence: native debugger session.
- [ ] **19.14** Clean stale debug resources — evidence: native debugger session.
- [ ] **19.15** Publish DAP integration receipt — evidence: native debugger session.

### Production release / services — Production Release

- [ ] **06.13** Perform clean-machine installer smoke — evidence: clean build and release artifact verification.
- [ ] **06.14** Freeze signed release manifest and hashes — evidence: clean build and release artifact verification.
- [ ] **06.15** Publish only after all mandatory gates PASS — evidence: clean build and release artifact verification.

## Batch 143 — Primary (15 actions)

### REAP / REAPSELF — GPU Entropy Decoder

- [ ] **10.13** Reduce decoded host staging — evidence: CPU/GPU byte parity and device-lease consumer receipt.
- [ ] **10.14** Verify GPU lease handoff — evidence: CPU/GPU byte parity and device-lease consumer receipt.
- [ ] **10.15** Publish full-parity entropy receipt — evidence: CPU/GPU byte parity and device-lease consumer receipt.

### Beaconism / residency — KV Cache & Sessions

- [ ] **13.13** Compare GPU/CPU cache parity — evidence: session/KV lifecycle and cancellation test.
- [ ] **13.14** Stress 1000 session reuses — evidence: session/KV lifecycle and cancellation test.
- [ ] **13.15** Publish KV lifecycle receipt — evidence: session/KV lifecycle and cancellation test.

### Original architecture / runtime — Tokenizer & Streaming

- [ ] **14.13** Test troublesome model templates — evidence: exact decoded bytes and stream completion.
- [ ] **14.14** Run long Unicode generation — evidence: exact decoded bytes and stream completion.
- [ ] **14.15** Publish tokenizer acceptance — evidence: exact decoded bytes and stream completion.

### Expanded IDE / tools — Integrated Terminal

- [ ] **20.13** Reopen terminal session — evidence: real child process and exit code.
- [ ] **20.14** Stress repeated command execution — evidence: real child process and exit code.
- [ ] **20.15** Publish terminal acceptance — evidence: real child process and exit code.

### Production release / services — CI, Stubs & Packaging

- [ ] **30.13** Generate artifact SHA-256 manifest — evidence: build ownership and installation evidence.
- [ ] **30.14** Perform clean checkout smoke — evidence: build ownership and installation evidence.
- [ ] **30.15** Block promotion on missing evidence — evidence: build ownership and installation evidence.

## Batch 144 — Primary (15 actions)

### REAP / REAPSELF — Canonical Model Loader

- [ ] **26.13** Handle clean unload — evidence: real model loading and bounds checks.
- [ ] **26.14** Recover from bad package — evidence: real model loading and bounds checks.
- [ ] **26.15** Publish loader support matrix — evidence: real model loading and bounds checks.

### Deep2 / native compute — Native MoE Stability

- [ ] **09.13** Compare original/reduced coherent generation — evidence: expert routing, execution and device-loss recovery.
- [ ] **09.14** Run 1K-token MoE endurance — evidence: expert routing, execution and device-loss recovery.
- [ ] **09.15** Publish device-loss-free MoE receipt — evidence: expert routing, execution and device-loss recovery.

### Original architecture / runtime — Configuration & Crypto

- [ ] **29.13** Detect embedded secrets — evidence: configuration persistence and integrity.
- [ ] **29.14** Validate dependency provenance — evidence: configuration persistence and integrity.
- [ ] **29.15** Publish config and security receipts — evidence: configuration persistence and integrity.

### Expanded IDE / tools — Agentic Runtime

- [ ] **18.13** Test repeated tool-failure recovery — evidence: authorized tool workflow and cancellation.
- [ ] **18.14** Benchmark cold and warm runs — evidence: authorized tool workflow and cancellation.
- [ ] **18.15** Publish agent reliability receipt — evidence: authorized tool workflow and cancellation.

### Production release / services — Performance, Soak & Certification

- [ ] **31.13** Run cancellation/device-loss storm — evidence: measured performance, soak and integrated release evidence.
- [ ] **31.14** Verify source-bound all-green receipts — evidence: measured performance, soak and integrated release evidence.
- [ ] **31.15** Freeze signed production certificate — evidence: measured performance, soak and integrated release evidence.

## Batch 145 — Primary (15 actions)

### REAP / REAPSELF — REAP Model ROM

- [ ] **24.13** Prove exact reconstruction where promised — evidence: source-independent ROM execution.
- [ ] **24.14** Test memory-bounded ROM decode — evidence: source-independent ROM execution.
- [ ] **24.15** Publish ROM certification — evidence: source-independent ROM execution.

### Deep2 / native compute — Vulkan Q4/Q6 GEMV

- [ ] **07.13** Test async fence completion — evidence: scalar/Vulkan kernel comparison on physical adapters.
- [ ] **07.14** Benchmark warm/cold GPU decode — evidence: scalar/Vulkan kernel comparison on physical adapters.
- [ ] **07.15** Publish Q4/Q6 GPU parity receipt — evidence: scalar/Vulkan kernel comparison on physical adapters.

### Beaconism / residency — Runtime Hotpatching

- [ ] **27.13** Exercise concurrent patch attempts — evidence: immutable backing and transactional rollback.
- [ ] **27.14** Remove archived no-op patch symbols — evidence: immutable backing and transactional rollback.
- [ ] **27.15** Publish patch correctness receipt — evidence: immutable backing and transactional rollback.

### Expanded IDE / tools — ScreenPilot Vision

- [ ] **22.13** Cancel in-progress action — evidence: real vision inference.
- [ ] **22.14** Stress see-reason-act loop — evidence: real vision inference.
- [ ] **22.15** Publish visual inference E2E receipt — evidence: real vision inference.

### Production release / services — Local API Server

- [ ] **16.13** Handle request timeouts — evidence: request/response and streaming integration.
- [ ] **16.14** Run sustained 100-client test — evidence: request/response and streaming integration.
- [ ] **16.15** Publish server compatibility receipt — evidence: request/response and streaming integration.

## Batch 146 — Primary (15 actions)

### REAP / REAPSELF — REAPSELF

- [ ] **01.01** Prove package-only reconstruction with original GGUF absent — evidence: byte-exact codec/reconstruction and source-independent package inference.
- [ ] **01.02** Confirm RAW and ZERO codec byte parity — evidence: byte-exact codec/reconstruction and source-independent package inference.
- [ ] **01.03** Confirm CONSTANT and REPEAT codec byte parity — evidence: byte-exact codec/reconstruction and source-independent package inference.

### Deep2 / native compute — CPU Reference Backend

- [ ] **12.13** Detect nonfinite logits — evidence: scalar reference output.
- [ ] **12.14** Check CPU fallback ownership — evidence: scalar reference output.
- [ ] **12.15** Publish scalar reference hash — evidence: scalar reference output.

### Beaconism / residency — Beaconism

- [ ] **03.01** Enforce generation-qualified admission/release — evidence: generation-qualified lifetime, accounting and measured device residency.
- [ ] **03.02** Reject stale/double lease release — evidence: generation-qualified lifetime, accounting and measured device residency.
- [ ] **03.03** Coalesce same-tensor concurrent acquisitions — evidence: generation-qualified lifetime, accounting and measured device residency.

### Original architecture / runtime — Original Architecture

- [ ] **04.01** Use actual immutable file-backed tensor bytes — evidence: actual historical launcher and native execution.
- [ ] **04.02** Enforce transactional patch publication — evidence: actual historical launcher and native execution.
- [ ] **04.03** Reconstruct base before patch reapply — evidence: actual historical launcher and native execution.

### Production release / services — Colibri Provider

- [ ] **17.13** Integrate agent execution — evidence: provider model discovery and generation.
- [ ] **17.14** Record provider fallback reason — evidence: provider model discovery and generation.
- [ ] **17.15** Publish Colibri E2E receipt — evidence: provider model discovery and generation.

## Batch 147 — Primary (15 actions)

### REAP / REAPSELF — GPU Entropy Decoder

- [ ] **10.01** Freeze CPU range-coder golden vectors — evidence: CPU/GPU byte parity and device-lease consumer receipt.
- [ ] **10.02** Validate Fenwick update arithmetic — evidence: CPU/GPU byte parity and device-lease consumer receipt.
- [ ] **10.03** Match Fenwick rescale threshold — evidence: CPU/GPU byte parity and device-lease consumer receipt.

### Deep2 / native compute — Architecture Support Matrix

- [ ] **15.13** Compare Vulkan logits — evidence: real architecture model matrix.
- [ ] **15.14** Record per-family limitations — evidence: real architecture model matrix.
- [ ] **15.15** Publish architecture support matrix — evidence: real architecture model matrix.

### Beaconism / residency — Dual GPU Placement

- [ ] **11.01** Record exact physical GPU identities — evidence: physical device IDs, contiguous placement and ownership traces.
- [ ] **11.02** Assign layers by available VRAM — evidence: physical device IDs, contiguous placement and ownership traces.
- [ ] **11.03** Enforce per-device residency limits — evidence: physical device IDs, contiguous placement and ownership traces.

### Original architecture / runtime — Universal Emulator

- [ ] **25.01** Define supported emulated targets — evidence: deterministic emulator execution.
- [ ] **25.02** Load canonical emulator implementation — evidence: deterministic emulator execution.
- [ ] **25.03** Implement memory address model — evidence: deterministic emulator execution.

### Expanded IDE / tools — Sunshine Integration

- [ ] **23.13** Test Windows runtime lifecycle — evidence: actual Sunshine lifecycle.
- [ ] **23.14** Package required components — evidence: actual Sunshine lifecycle.
- [ ] **23.15** Publish Sunshine acceptance — evidence: actual Sunshine lifecycle.

## Batch 148 — Primary (15 actions)

### Deep2 / native compute — Deep2

- [ ] **02.01** Capture CPU reference prefill logits — evidence: native logits and coherent sustained model execution.
- [ ] **02.02** Capture native prefill logits — evidence: native logits and coherent sustained model execution.
- [ ] **02.03** Report first-divergent token/op — evidence: native logits and coherent sustained model execution.

### Beaconism / residency — KV Cache & Sessions

- [ ] **13.01** Reset KV metadata on new request — evidence: session/KV lifecycle and cancellation test.
- [ ] **13.02** Reject overflow at max position — evidence: session/KV lifecycle and cancellation test.
- [ ] **13.03** Isolate concurrent session KV — evidence: session/KV lifecycle and cancellation test.

### Original architecture / runtime — Tokenizer & Streaming

- [ ] **14.01** Parse tokenizer metadata safely — evidence: exact decoded bytes and stream completion.
- [ ] **14.02** Validate vocabulary size — evidence: exact decoded bytes and stream completion.
- [ ] **14.03** Preserve architecture special tokens — evidence: exact decoded bytes and stream completion.

### Expanded IDE / tools — Browser & WebView

- [ ] **21.13** Observe WebView dependency packaging — evidence: navigation and DOM lifecycle.
- [ ] **21.14** Test repeated open/close — evidence: navigation and DOM lifecycle.
- [ ] **21.15** Publish browser acceptance — evidence: navigation and DOM lifecycle.

### Production release / services — Production Release

- [ ] **06.01** Parse-check release verification scripts — evidence: clean build and release artifact verification.
- [ ] **06.02** Reject certification without source SHA — evidence: clean build and release artifact verification.
- [ ] **06.03** Verify receipt-to-source identity — evidence: clean build and release artifact verification.

## Batch 149 — Primary (15 actions)

### REAP / REAPSELF — Canonical Model Loader

- [ ] **26.01** Select GGUF path — evidence: real model loading and bounds checks.
- [ ] **26.02** Enumerate GGUF shards — evidence: real model loading and bounds checks.
- [ ] **26.03** Select REAP package — evidence: real model loading and bounds checks.

### Beaconism / residency — Runtime Hotpatching

- [ ] **27.01** Resolve original tensor by model SHA — evidence: immutable backing and transactional rollback.
- [ ] **27.02** Validate patch type — evidence: immutable backing and transactional rollback.
- [ ] **27.03** Validate patch range — evidence: immutable backing and transactional rollback.

### Original architecture / runtime — Configuration & Crypto

- [ ] **29.01** Define config schema/version — evidence: configuration persistence and integrity.
- [ ] **29.02** Load persisted settings — evidence: configuration persistence and integrity.
- [ ] **29.03** Apply environment overrides — evidence: configuration persistence and integrity.

### Expanded IDE / tools — TTS Engine

- [ ] **28.13** Expose agent tool safely — evidence: actual synthesis and audio lifecycle.
- [ ] **28.14** Test 100 repeated syntheses — evidence: actual synthesis and audio lifecycle.
- [ ] **28.15** Publish TTS acceptance — evidence: actual synthesis and audio lifecycle.

### Production release / services — CI, Stubs & Packaging

- [ ] **30.01** Record branch head SHA — evidence: build ownership and installation evidence.
- [ ] **30.02** Deduplicate redundant CI triggers — evidence: build ownership and installation evidence.
- [ ] **30.03** Compile clean Win32 Release — evidence: build ownership and installation evidence.

## Batch 150 — Primary (15 actions)

### REAP / REAPSELF — REAP Model ROM

- [ ] **24.01** Version ROM format — evidence: source-independent ROM execution.
- [ ] **24.02** Bind source model SHA — evidence: source-independent ROM execution.
- [ ] **24.03** Enumerate stored tensors — evidence: source-independent ROM execution.

### Deep2 / native compute — SSM/Mamba Kernels

- [ ] **08.01** Discover SSM architecture in model metadata — evidence: convolution and recurrent-state CPU/GPU comparison.
- [ ] **08.02** Map input projection tensor shapes — evidence: convolution and recurrent-state CPU/GPU comparison.
- [ ] **08.03** Implement depthwise causal conv1d — evidence: convolution and recurrent-state CPU/GPU comparison.

### Original architecture / runtime — Original Architecture

- [ ] **04.10** Connect native emulator execution — evidence: actual historical launcher and native execution.
- [ ] **04.11** Verify MASM symbol ownership — evidence: actual historical launcher and native execution.
- [ ] **04.12** Connect GPU tensor consumption — evidence: actual historical launcher and native execution.

### Expanded IDE / tools — Expanded IDE

- [ ] **05.01** Preserve dirty-state across failed save — evidence: functional editor-to-agent-to-build workflow.
- [ ] **05.02** Restore active tab selection on load failure — evidence: functional editor-to-agent-to-build workflow.
- [ ] **05.03** Validate all tab identity boundaries — evidence: functional editor-to-agent-to-build workflow.

### Production release / services — Performance, Soak & Certification

- [ ] **31.01** Record model loading cold time — evidence: measured performance, soak and integrated release evidence.
- [ ] **31.02** Record REAPSELF package loading time — evidence: measured performance, soak and integrated release evidence.
- [ ] **31.03** Measure cold prefill TPS — evidence: measured performance, soak and integrated release evidence.

## Batch 151 — Kicker (15 actions)

### REAP / REAPSELF — REAPSELF

- [ ] **01.10** Bound transient scratch workspace — evidence: byte-exact codec/reconstruction and source-independent package inference.
- [ ] **01.11** Enforce host-only Beaconism admission in memoryless mode — evidence: byte-exact codec/reconstruction and source-independent package inference.
- [ ] **01.12** Release generation-qualified reservations on every exit — evidence: byte-exact codec/reconstruction and source-independent package inference.

### Deep2 / native compute — Native MoE Stability

- [ ] **09.01** Validate expert count and active-expert metadata — evidence: expert routing, execution and device-loss recovery.
- [ ] **09.02** Compare router top-k indices — evidence: expert routing, execution and device-loss recovery.
- [ ] **09.03** Verify expert weight quantization — evidence: expert routing, execution and device-loss recovery.

### Beaconism / residency — Beaconism

- [ ] **03.10** Reject device-unsafe placement after quarantine — evidence: generation-qualified lifetime, accounting and measured device residency.
- [ ] **03.11** Recover only drained device generations — evidence: generation-qualified lifetime, accounting and measured device residency.
- [ ] **03.12** Track cross-GPU ownership and transfers — evidence: generation-qualified lifetime, accounting and measured device residency.

### Expanded IDE / tools — Debug Adapter

- [ ] **19.01** Launch debug adapter process — evidence: native debugger session.
- [ ] **19.02** Attach when advertised — evidence: native debugger session.
- [ ] **19.03** Set and clear breakpoints — evidence: native debugger session.

### Production release / services — Local API Server

- [ ] **16.01** Bind loopback server lifecycle — evidence: request/response and streaming integration.
- [ ] **16.02** Implement model listing — evidence: request/response and streaming integration.
- [ ] **16.03** Validate completion request JSON — evidence: request/response and streaming integration.

## Batch 152 — Kicker (15 actions)

### REAP / REAPSELF — GPU Entropy Decoder

- [ ] **10.10** Compare all entropy blocks to CPU — evidence: CPU/GPU byte parity and device-lease consumer receipt.
- [ ] **10.11** Investigate historical 563/566 failures — evidence: CPU/GPU byte parity and device-lease consumer receipt.
- [ ] **10.12** Prohibit silent CPU fallback in certified path — evidence: CPU/GPU byte parity and device-lease consumer receipt.

### Deep2 / native compute — Vulkan Q4/Q6 GEMV

- [ ] **07.01** Enumerate R9700 and RX7800XT physical adapters — evidence: scalar/Vulkan kernel comparison on physical adapters.
- [ ] **07.02** Verify PCI and vendor identity — evidence: scalar/Vulkan kernel comparison on physical adapters.
- [ ] **07.03** Validate Q4_K packed block geometry — evidence: scalar/Vulkan kernel comparison on physical adapters.

### Beaconism / residency — Dual GPU Placement

- [ ] **11.10** Rebalance after device loss — evidence: physical device IDs, contiguous placement and ownership traces.
- [ ] **11.11** Verify single-GPU fallback quality — evidence: physical device IDs, contiguous placement and ownership traces.
- [ ] **11.12** Run concurrent agent decode — evidence: physical device IDs, contiguous placement and ownership traces.

### Original architecture / runtime — Universal Emulator

- [ ] **25.10** Connect DAP debugger — evidence: deterministic emulator execution.
- [ ] **25.11** Connect IDE view — evidence: deterministic emulator execution.
- [ ] **25.12** Integrate ROM model loader — evidence: deterministic emulator execution.

### Production release / services — Colibri Provider

- [ ] **17.01** Discover local provider endpoint — evidence: provider model discovery and generation.
- [ ] **17.02** Validate model listing schema — evidence: provider model discovery and generation.
- [ ] **17.03** Select provider model — evidence: provider model discovery and generation.

## Batch 153 — Kicker (15 actions)

### REAP / REAPSELF — Canonical Model Loader

- [ ] **26.10** Request residency admission — evidence: real model loading and bounds checks.
- [ ] **26.11** Report progress — evidence: real model loading and bounds checks.
- [ ] **26.12** Support cancellation — evidence: real model loading and bounds checks.

### Deep2 / native compute — CPU Reference Backend

- [ ] **12.01** Choose deterministic scalar baseline — evidence: scalar reference output.
- [ ] **12.02** Validate Q4_K unpacking — evidence: scalar reference output.
- [ ] **12.03** Validate Q6_K unpacking — evidence: scalar reference output.

### Beaconism / residency — KV Cache & Sessions

- [ ] **13.10** Verify truncated-context policy — evidence: session/KV lifecycle and cancellation test.
- [ ] **13.11** Verify dual-GPU KV owner — evidence: session/KV lifecycle and cancellation test.
- [ ] **13.12** Test 100K-token metadata bounds — evidence: session/KV lifecycle and cancellation test.

### Original architecture / runtime — Tokenizer & Streaming

- [ ] **14.10** Prevent duplicate streamed bytes — evidence: exact decoded bytes and stream completion.
- [ ] **14.11** Verify server/client stream agreement — evidence: exact decoded bytes and stream completion.
- [ ] **14.12** Compare reference token IDs — evidence: exact decoded bytes and stream completion.

### Expanded IDE / tools — Integrated Terminal

- [ ] **20.01** Create native child process — evidence: real child process and exit code.
- [ ] **20.02** Apply requested cwd — evidence: real child process and exit code.
- [ ] **20.03** Inject environment block — evidence: real child process and exit code.

## Batch 154 — Kicker (15 actions)

### Deep2 / native compute — Architecture Support Matrix

- [ ] **15.01** Identify supported dense GPT model — evidence: real architecture model matrix.
- [ ] **15.02** Identify Llama/Qwen attention — evidence: real architecture model matrix.
- [ ] **15.03** Identify Nemotron hybrid blocks — evidence: real architecture model matrix.

### Beaconism / residency — Runtime Hotpatching

- [ ] **27.10** Invalidate GPU residency — evidence: immutable backing and transactional rollback.
- [ ] **27.11** Coordinate active requests — evidence: immutable backing and transactional rollback.
- [ ] **27.12** Reject stale model identity — evidence: immutable backing and transactional rollback.

### Original architecture / runtime — Configuration & Crypto

- [ ] **29.10** Verify nonce uniqueness — evidence: configuration persistence and integrity.
- [ ] **29.11** Verify key lifecycle — evidence: configuration persistence and integrity.
- [ ] **29.12** Reject tampered encrypted package — evidence: configuration persistence and integrity.

### Expanded IDE / tools — Agentic Runtime

- [ ] **18.01** Validate tool schema — evidence: authorized tool workflow and cancellation.
- [ ] **18.02** Check tool permission policy — evidence: authorized tool workflow and cancellation.
- [ ] **18.03** Bind authorized model endpoint — evidence: authorized tool workflow and cancellation.

### Production release / services — Production Release

- [ ] **06.10** Build independently reproducible package — evidence: clean build and release artifact verification.
- [ ] **06.11** Inventory shipping binary dependencies — evidence: clean build and release artifact verification.
- [ ] **06.12** Capture dual-GPU hardware receipts — evidence: clean build and release artifact verification.

## Batch 155 — Kicker (15 actions)

### REAP / REAPSELF — REAP Model ROM

- [ ] **24.10** Connect REAPSELF records — evidence: source-independent ROM execution.
- [ ] **24.11** Connect Deep2 runtime — evidence: source-independent ROM execution.
- [ ] **24.12** Support format migration — evidence: source-independent ROM execution.

### Beaconism / residency — Beaconism

- [ ] **03.04** Preserve pinned residency through eviction — evidence: generation-qualified lifetime, accounting and measured device residency.
- [ ] **03.05** Bound prefetch queue and cancellation — evidence: generation-qualified lifetime, accounting and measured device residency.
- [ ] **03.06** Drain shutdown futures before destruction — evidence: generation-qualified lifetime, accounting and measured device residency.

### Original architecture / runtime — Original Architecture

- [ ] **04.04** Check patch toggle and removal rollback — evidence: actual historical launcher and native execution.
- [ ] **04.05** Bound base-plus-patch-plus-staging memory — evidence: actual historical launcher and native execution.
- [ ] **04.06** Resolve real native backend entrypoints — evidence: actual historical launcher and native execution.

### Expanded IDE / tools — ScreenPilot Vision

- [ ] **22.01** Capture fresh screen frame — evidence: real vision inference.
- [ ] **22.02** Authenticate capture session — evidence: real vision inference.
- [ ] **22.03** Enforce user action permissions — evidence: real vision inference.

### Production release / services — CI, Stubs & Packaging

- [ ] **30.10** Exclude archived reference objects — evidence: build ownership and installation evidence.
- [ ] **30.11** Inventory runtime dependencies — evidence: build ownership and installation evidence.
- [ ] **30.12** Build portable artifact — evidence: build ownership and installation evidence.

## Batch 156 — Kicker (15 actions)

### REAP / REAPSELF — REAPSELF

- [ ] **01.04** Confirm DICTIONARY reference bounds — evidence: byte-exact codec/reconstruction and source-independent package inference.
- [ ] **01.05** Confirm BITPACK and DELTA parity — evidence: byte-exact codec/reconstruction and source-independent package inference.
- [ ] **01.06** Confirm RLE and LZ parity — evidence: byte-exact codec/reconstruction and source-independent package inference.

### Deep2 / native compute — Deep2

- [ ] **02.10** Enable safe native Vulkan MoE routing — evidence: native logits and coherent sustained model execution.
- [ ] **02.11** Prove persistent KV read/write ownership — evidence: native logits and coherent sustained model execution.
- [ ] **02.12** Verify multistep prefill-to-decode parity — evidence: native logits and coherent sustained model execution.

### Original architecture / runtime — Universal Emulator

- [ ] **25.04** Implement CPU/device register abstraction — evidence: deterministic emulator execution.
- [ ] **25.05** Decode valid instructions — evidence: deterministic emulator execution.
- [ ] **25.06** Trap invalid instructions — evidence: deterministic emulator execution.

### Expanded IDE / tools — Sunshine Integration

- [ ] **23.01** Locate canonical Sunshine implementation — evidence: actual Sunshine lifecycle.
- [ ] **23.02** Identify build target — evidence: actual Sunshine lifecycle.
- [ ] **23.03** Link native IDE command — evidence: actual Sunshine lifecycle.

### Production release / services — Performance, Soak & Certification

- [ ] **31.10** Run R9700-only endurance — evidence: measured performance, soak and integrated release evidence.
- [ ] **31.11** Run RX7800XT-only endurance — evidence: measured performance, soak and integrated release evidence.
- [ ] **31.12** Run dual-GPU endurance — evidence: measured performance, soak and integrated release evidence.

## Batch 157 — Kicker (15 actions)

### REAP / REAPSELF — GPU Entropy Decoder

- [ ] **10.04** Verify initial range-code bytes — evidence: CPU/GPU byte parity and device-lease consumer receipt.
- [ ] **10.05** Verify cumulative model lookup — evidence: CPU/GPU byte parity and device-lease consumer receipt.
- [ ] **10.06** Verify bitstream termination — evidence: CPU/GPU byte parity and device-lease consumer receipt.

### Deep2 / native compute — SSM/Mamba Kernels

- [ ] **08.10** Synchronize SSM buffers with KV path — evidence: convolution and recurrent-state CPU/GPU comparison.
- [ ] **08.11** Compare CPU and GPU SSM outputs — evidence: convolution and recurrent-state CPU/GPU comparison.
- [ ] **08.12** Test two concurrent SSM sessions — evidence: convolution and recurrent-state CPU/GPU comparison.

### Beaconism / residency — Dual GPU Placement

- [ ] **11.04** Avoid duplicate tensor uploads — evidence: physical device IDs, contiguous placement and ownership traces.
- [ ] **11.05** Bind KV buffers to owning device — evidence: physical device IDs, contiguous placement and ownership traces.
- [ ] **11.06** Synchronize cross-device transfers — evidence: physical device IDs, contiguous placement and ownership traces.

### Expanded IDE / tools — Browser & WebView

- [ ] **21.01** Load HTTPS site — evidence: navigation and DOM lifecycle.
- [ ] **21.02** Handle certificate errors — evidence: navigation and DOM lifecycle.
- [ ] **21.03** Navigate forward/back — evidence: navigation and DOM lifecycle.

### Production release / services — Local API Server

- [ ] **16.10** Provide model load/unload feedback — evidence: request/response and streaming integration.
- [ ] **16.11** Enforce authentication on exposed ports — evidence: request/response and streaming integration.
- [ ] **16.12** Validate tool-call responses — evidence: request/response and streaming integration.

## Batch 158 — Kicker (15 actions)

### REAP / REAPSELF — Canonical Model Loader

- [ ] **26.04** Select REAPSELF package — evidence: real model loading and bounds checks.
- [ ] **26.05** Select ROM image — evidence: real model loading and bounds checks.
- [ ] **26.06** Validate container metadata — evidence: real model loading and bounds checks.

### Deep2 / native compute — Native MoE Stability

- [ ] **09.10** Free stale command buffers — evidence: expert routing, execution and device-loss recovery.
- [ ] **09.11** Recompute state after fallback — evidence: expert routing, execution and device-loss recovery.
- [ ] **09.12** Test 24/128 expert reduction semantics — evidence: expert routing, execution and device-loss recovery.

### Beaconism / residency — KV Cache & Sessions

- [ ] **13.04** Validate prefill-to-decode handoff — evidence: session/KV lifecycle and cancellation test.
- [ ] **13.05** Test per-token KV append — evidence: session/KV lifecycle and cancellation test.
- [ ] **13.06** Test attention over cached keys — evidence: session/KV lifecycle and cancellation test.

### Original architecture / runtime — Tokenizer & Streaming

- [ ] **14.04** Handle Harmony and plain templates — evidence: exact decoded bytes and stream completion.
- [ ] **14.05** Verify token-to-byte decode — evidence: exact decoded bytes and stream completion.
- [ ] **14.06** Handle split UTF-8 sequences — evidence: exact decoded bytes and stream completion.

### Production release / services — Colibri Provider

- [ ] **17.10** Enforce timeout — evidence: provider model discovery and generation.
- [ ] **17.11** Prevent duplicate emitted tokens — evidence: provider model discovery and generation.
- [ ] **17.12** Expose provider health to UI — evidence: provider model discovery and generation.

## Batch 159 — Kicker (15 actions)

### REAP / REAPSELF — REAP Model ROM

- [ ] **24.04** Preserve reconstruction metadata — evidence: source-independent ROM execution.
- [ ] **24.05** Validate physical offsets — evidence: source-independent ROM execution.
- [ ] **24.06** Verify ROM manifest checksum — evidence: source-independent ROM execution.

### Deep2 / native compute — Vulkan Q4/Q6 GEMV

- [ ] **07.10** Isolate first divergent reduction op — evidence: scalar/Vulkan kernel comparison on physical adapters.
- [ ] **07.11** Validate accumulator precision — evidence: scalar/Vulkan kernel comparison on physical adapters.
- [ ] **07.12** Test descriptor lifetime across dispatch — evidence: scalar/Vulkan kernel comparison on physical adapters.

### Beaconism / residency — Runtime Hotpatching

- [ ] **27.04** Bound patch allocation — evidence: immutable backing and transactional rollback.
- [ ] **27.05** Apply patch transactionally — evidence: immutable backing and transactional rollback.
- [ ] **27.06** Rollback after read failure — evidence: immutable backing and transactional rollback.

### Original architecture / runtime — Configuration & Crypto

- [ ] **29.04** Apply CLI precedence — evidence: configuration persistence and integrity.
- [ ] **29.05** Reject invalid GPU selection — evidence: configuration persistence and integrity.
- [ ] **29.06** Validate model paths — evidence: configuration persistence and integrity.

### Expanded IDE / tools — TTS Engine

- [ ] **28.01** Initialize native TTS backend — evidence: actual synthesis and audio lifecycle.
- [ ] **28.02** Enumerate installed voices — evidence: actual synthesis and audio lifecycle.
- [ ] **28.03** Select requested voice — evidence: actual synthesis and audio lifecycle.

## Batch 160 — Kicker (15 actions)

### Deep2 / native compute — CPU Reference Backend

- [ ] **12.10** Verify entropy decode reference — evidence: scalar reference output.
- [ ] **12.11** Verify tokenizer encode/decode — evidence: scalar reference output.
- [ ] **12.12** Measure thread scaling — evidence: scalar reference output.

### Beaconism / residency — Beaconism

- [ ] **03.07** Verify reentrant observer callbacks — evidence: generation-qualified lifetime, accounting and measured device residency.
- [ ] **03.08** Account RAM alignment and mapped bytes — evidence: generation-qualified lifetime, accounting and measured device residency.
- [ ] **03.09** Account external GPU reservations — evidence: generation-qualified lifetime, accounting and measured device residency.

### Original architecture / runtime — Original Architecture

- [ ] **04.07** Exclude archived linker stubs — evidence: actual historical launcher and native execution.
- [ ] **04.08** Validate model architecture metadata — evidence: actual historical launcher and native execution.
- [ ] **04.09** Connect canonical REAP ROM loader — evidence: actual historical launcher and native execution.

### Expanded IDE / tools — Expanded IDE

- [ ] **05.10** Verify model selector and backend discovery — evidence: functional editor-to-agent-to-build workflow.
- [ ] **05.11** Verify agent tool permissions and cancellation — evidence: functional editor-to-agent-to-build workflow.
- [ ] **05.12** Connect Sunshine lifecycle to IDE — evidence: functional editor-to-agent-to-build workflow.

### Production release / services — Production Release

- [ ] **06.04** Check artifact length, checksum and mutation — evidence: clean build and release artifact verification.
- [ ] **06.05** Preserve failed-job logs — evidence: clean build and release artifact verification.
- [ ] **06.06** Generate CTest JUnit artifacts — evidence: clean build and release artifact verification.
