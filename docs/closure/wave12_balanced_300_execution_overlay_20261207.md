# Wave 12 — balanced 20 × 15 priority execution overlay

Pinned master source: `041bf175051ddca3b78f539d590ae25ac6f60674`. This is a reordered execution view of [the 465-target master ledger](./31_batch_465_target_ledger_20261207.md), not 300 additional requirements or a completion receipt. All 36 subsystem definitions remain authoritative in [the subsystem inventory](./36_subsystem_backend_definition_of_done_20261207.md). Existing 300-target Issue #157 remains valid; this alternate rotation does not supersede its scope or waive remaining work.

**Rules:** 10 primary + 10 kicker batches, each exactly 15 unique master IDs. Five of six lanes receive three targets per batch; omitted lane rotates. Lane grouping reflects execution ownership, not exclusive subsystem ownership. All 31 master batches represented; the other 165 master IDs remain mandatory as applicable. Every checkbox remains open until actual commit, test and exact-source runtime/hardware evidence are recorded. Merge diagnostics are advisory; no force-push, no stale overwrite, no certification from an unbuilt tree. Resolve overlapping launcher and Deep2 branches before full Windows/AMD acceptance.

## Lane allocation

- REAP / REAPSELF: 48 targets
- Deep2 / native compute: 48 targets
- Beaconism / residency: 51 targets
- Original architecture / runtime: 51 targets
- Expanded IDE / tools: 51 targets
- Production release / services: 51 targets

## Primary 01 — 15 targets

### Deep2 / native compute

- [ ] **02.01** Capture CPU reference prefill logits
- [ ] **02.02** Capture native prefill logits
- [ ] **02.03** Report first-divergent token/op

### Beaconism / residency

- [ ] **03.01** Enforce generation-qualified admission/release
- [ ] **03.02** Reject stale/double lease release
- [ ] **03.03** Coalesce same-tensor concurrent acquisitions

### Original architecture / runtime

- [ ] **04.01** Use actual immutable file-backed tensor bytes
- [ ] **04.02** Enforce transactional patch publication
- [ ] **04.03** Reconstruct base before patch reapply

### Expanded IDE / tools

- [ ] **05.01** Preserve dirty-state across failed save
- [ ] **05.02** Restore active tab selection on load failure
- [ ] **05.03** Validate all tab identity boundaries

### Production release / services

- [ ] **06.01** Parse-check release verification scripts
- [ ] **06.02** Reject certification without source SHA
- [ ] **06.03** Verify receipt-to-source identity

## Primary 02 — 15 targets

### REAP / REAPSELF

- [ ] **01.01** Prove package-only reconstruction with original GGUF absent
- [ ] **01.02** Confirm RAW and ZERO codec byte parity
- [ ] **01.03** Confirm CONSTANT and REPEAT codec byte parity

### Beaconism / residency

- [ ] **11.01** Record exact physical GPU identities
- [ ] **11.02** Assign layers by available VRAM
- [ ] **11.03** Enforce per-device residency limits

### Original architecture / runtime

- [ ] **25.01** Define supported emulated targets
- [ ] **25.02** Load canonical emulator implementation
- [ ] **25.03** Implement memory address model

### Expanded IDE / tools

- [ ] **18.01** Validate tool schema
- [ ] **18.02** Check tool permission policy
- [ ] **18.03** Bind authorized model endpoint

### Production release / services

- [ ] **16.01** Bind loopback server lifecycle
- [ ] **16.02** Implement model listing
- [ ] **16.03** Validate completion request JSON

## Primary 03 — 15 targets

### REAP / REAPSELF

- [ ] **10.01** Freeze CPU range-coder golden vectors
- [ ] **10.02** Validate Fenwick update arithmetic
- [ ] **10.03** Match Fenwick rescale threshold

### Deep2 / native compute

- [ ] **07.01** Enumerate R9700 and RX7800XT physical adapters
- [ ] **07.02** Verify PCI and vendor identity
- [ ] **07.03** Validate Q4_K packed block geometry

### Original architecture / runtime

- [ ] **14.01** Parse tokenizer metadata safely
- [ ] **14.02** Validate vocabulary size
- [ ] **14.03** Preserve architecture special tokens

### Expanded IDE / tools

- [ ] **19.01** Launch debug adapter process
- [ ] **19.02** Attach when advertised
- [ ] **19.03** Set and clear breakpoints

### Production release / services

- [ ] **17.01** Discover local provider endpoint
- [ ] **17.02** Validate model listing schema
- [ ] **17.03** Select provider model

## Primary 04 — 15 targets

### REAP / REAPSELF

- [ ] **24.01** Version ROM format
- [ ] **24.02** Bind source model SHA
- [ ] **24.03** Enumerate stored tensors

### Deep2 / native compute

- [ ] **08.01** Discover SSM architecture in model metadata
- [ ] **08.02** Map input projection tensor shapes
- [ ] **08.03** Implement depthwise causal conv1d

### Beaconism / residency

- [ ] **13.01** Reset KV metadata on new request
- [ ] **13.02** Reject overflow at max position
- [ ] **13.03** Isolate concurrent session KV

### Expanded IDE / tools

- [ ] **20.01** Create native child process
- [ ] **20.02** Apply requested cwd
- [ ] **20.03** Inject environment block

### Production release / services

- [ ] **30.01** Record branch head SHA
- [ ] **30.02** Deduplicate redundant CI triggers
- [ ] **30.03** Compile clean Win32 Release

## Primary 05 — 15 targets

### REAP / REAPSELF

- [ ] **26.01** Select GGUF path
- [ ] **26.02** Enumerate GGUF shards
- [ ] **26.03** Select REAP package

### Deep2 / native compute

- [ ] **09.01** Validate expert count and active-expert metadata
- [ ] **09.02** Compare router top-k indices
- [ ] **09.03** Verify expert weight quantization

### Beaconism / residency

- [ ] **27.01** Resolve original tensor by model SHA
- [ ] **27.02** Validate patch type
- [ ] **27.03** Validate patch range

### Original architecture / runtime

- [ ] **29.01** Define config schema/version
- [ ] **29.02** Load persisted settings
- [ ] **29.03** Apply environment overrides

### Production release / services

- [ ] **31.01** Record model loading cold time
- [ ] **31.02** Record REAPSELF package loading time
- [ ] **31.03** Measure cold prefill TPS

## Primary 06 — 15 targets

### REAP / REAPSELF

- [ ] **01.04** Confirm DICTIONARY reference bounds
- [ ] **01.05** Confirm BITPACK and DELTA parity
- [ ] **01.06** Confirm RLE and LZ parity

### Deep2 / native compute

- [ ] **12.01** Choose deterministic scalar baseline
- [ ] **12.02** Validate Q4_K unpacking
- [ ] **12.03** Validate Q6_K unpacking

### Beaconism / residency

- [ ] **03.04** Preserve pinned residency through eviction
- [ ] **03.05** Bound prefetch queue and cancellation
- [ ] **03.06** Drain shutdown futures before destruction

### Original architecture / runtime

- [ ] **04.04** Check patch toggle and removal rollback
- [ ] **04.05** Bound base-plus-patch-plus-staging memory
- [ ] **04.06** Resolve real native backend entrypoints

### Expanded IDE / tools

- [ ] **21.01** Load HTTPS site
- [ ] **21.02** Handle certificate errors
- [ ] **21.03** Navigate forward/back

## Primary 07 — 15 targets

### Deep2 / native compute

- [ ] **15.01** Identify supported dense GPT model
- [ ] **15.02** Identify Llama/Qwen attention
- [ ] **15.03** Identify Nemotron hybrid blocks

### Beaconism / residency

- [ ] **11.04** Avoid duplicate tensor uploads
- [ ] **11.05** Bind KV buffers to owning device
- [ ] **11.06** Synchronize cross-device transfers

### Original architecture / runtime

- [ ] **25.04** Implement CPU/device register abstraction
- [ ] **25.05** Decode valid instructions
- [ ] **25.06** Trap invalid instructions

### Expanded IDE / tools

- [ ] **22.01** Capture fresh screen frame
- [ ] **22.02** Authenticate capture session
- [ ] **22.03** Enforce user action permissions

### Production release / services

- [ ] **06.04** Check artifact length, checksum and mutation
- [ ] **06.05** Preserve failed-job logs
- [ ] **06.06** Generate CTest JUnit artifacts

## Primary 08 — 15 targets

### REAP / REAPSELF

- [ ] **10.04** Verify initial range-code bytes
- [ ] **10.05** Verify cumulative model lookup
- [ ] **10.06** Verify bitstream termination

### Beaconism / residency

- [ ] **13.04** Validate prefill-to-decode handoff
- [ ] **13.05** Test per-token KV append
- [ ] **13.06** Test attention over cached keys

### Original architecture / runtime

- [ ] **14.04** Handle Harmony and plain templates
- [ ] **14.05** Verify token-to-byte decode
- [ ] **14.06** Handle split UTF-8 sequences

### Expanded IDE / tools

- [ ] **23.01** Locate canonical Sunshine implementation
- [ ] **23.02** Identify build target
- [ ] **23.03** Link native IDE command

### Production release / services

- [ ] **16.04** Validate chat template selection
- [ ] **16.05** Stream valid SSE events
- [ ] **16.06** Handle cancellation/disconnect

## Primary 09 — 15 targets

### REAP / REAPSELF

- [ ] **24.04** Preserve reconstruction metadata
- [ ] **24.05** Validate physical offsets
- [ ] **24.06** Verify ROM manifest checksum

### Deep2 / native compute

- [ ] **02.04** Verify Q4_K lm_head GEMV parity
- [ ] **02.05** Verify Q6_K dequant/GEMV parity
- [ ] **02.06** Verify MXFP4 router/expert parity

### Original architecture / runtime

- [ ] **29.04** Apply CLI precedence
- [ ] **29.05** Reject invalid GPU selection
- [ ] **29.06** Validate model paths

### Expanded IDE / tools

- [ ] **28.01** Initialize native TTS backend
- [ ] **28.02** Enumerate installed voices
- [ ] **28.03** Select requested voice

### Production release / services

- [ ] **17.04** Forward generation request
- [ ] **17.05** Receive streaming SSE
- [ ] **17.06** Handle empty chunks

## Primary 10 — 15 targets

### REAP / REAPSELF

- [ ] **26.04** Select REAPSELF package
- [ ] **26.05** Select ROM image
- [ ] **26.06** Validate container metadata

### Deep2 / native compute

- [ ] **07.04** Verify Q4_K block-wise dot products
- [ ] **07.05** Validate Q6_K scales and zero points
- [ ] **07.06** Compare Vulkan GEMV output to scalar CPU

### Beaconism / residency

- [ ] **27.04** Bound patch allocation
- [ ] **27.05** Apply patch transactionally
- [ ] **27.06** Rollback after read failure

### Expanded IDE / tools

- [ ] **05.04** Recover UTF-8 and unsaved document sessions
- [ ] **05.05** Test canonical GUI launcher from clean checkout
- [ ] **05.06** Run Win32 terminal lifecycle smoke

### Production release / services

- [ ] **30.04** Compile independent C++17 tests
- [ ] **30.05** Register complete CTest suite
- [ ] **30.06** Retain JUnit and failure logs

## Kicker 01 — 15 targets

### REAP / REAPSELF

- [ ] **01.07** Prove range-entropy decoder exactness
- [ ] **01.08** Verify GPU Fenwick decoder against CPU on every record
- [ ] **01.09** Reject corrupt record before output publication

### Deep2 / native compute

- [ ] **08.04** Verify convolution padding boundaries
- [ ] **08.05** Verify recurrent scan state
- [ ] **08.06** Handle state reset on new request

### Beaconism / residency

- [ ] **03.07** Verify reentrant observer callbacks
- [ ] **03.08** Account RAM alignment and mapped bytes
- [ ] **03.09** Account external GPU reservations

### Original architecture / runtime

- [ ] **04.07** Exclude archived linker stubs
- [ ] **04.08** Validate model architecture metadata
- [ ] **04.09** Connect canonical REAP ROM loader

### Production release / services

- [ ] **31.04** Measure warm prefill TPS
- [ ] **31.05** Measure sustained decode TPS
- [ ] **31.06** Record RAM/VRAM peak

## Kicker 02 — 15 targets

### REAP / REAPSELF

- [ ] **10.07** Validate GPU block offsets
- [ ] **10.08** Reject truncated block transfer
- [ ] **10.09** Handle GPU decoder cancellation

### Deep2 / native compute

- [ ] **09.04** Implement safe expert GEMV dispatch
- [ ] **09.05** Verify routing permutation
- [ ] **09.06** Implement bounded dispatch batching

### Beaconism / residency

- [ ] **11.07** Track command-buffer ownership
- [ ] **11.08** Test draft/target split
- [ ] **11.09** Test device-specific quarantine

### Original architecture / runtime

- [ ] **25.07** Validate resource bounds
- [ ] **25.08** Test deterministic execution
- [ ] **25.09** Expose step/run/pause API

### Expanded IDE / tools

- [ ] **18.04** Track per-agent conversation
- [ ] **18.05** Constrain tool recursion
- [ ] **18.06** Capture stdout/stderr separately

## Kicker 03 — 15 targets

### Deep2 / native compute

- [ ] **12.04** Validate MXFP4 decoding
- [ ] **12.05** Verify norm operations
- [ ] **12.06** Verify attention score and softmax

### Beaconism / residency

- [ ] **13.07** Test cache layout across GQA heads
- [ ] **13.08** Handle cancellation cleanup
- [ ] **13.09** Handle unload/reload cleanup

### Original architecture / runtime

- [ ] **14.07** Reject invalid continuation bytes
- [ ] **14.08** Handle cancellation mid-codepoint
- [ ] **14.09** Apply EOS and stop sequences

### Expanded IDE / tools

- [ ] **19.04** Verify conditional breakpoint handling
- [ ] **19.05** Step over
- [ ] **19.06** Step into

### Production release / services

- [ ] **06.07** Build Win32 native Release cleanly
- [ ] **06.08** Build Linux reference closure targets
- [ ] **06.09** Detect unresolved symbols and no-op stubs

## Kicker 04 — 15 targets

### REAP / REAPSELF

- [ ] **24.07** Reject corrupt ROM input
- [ ] **24.08** Support stream-only ROM loader
- [ ] **24.09** Map ROM architecture

### Beaconism / residency

- [ ] **27.07** Reconstruct immutable base
- [ ] **27.08** Avoid patch ordering drift
- [ ] **27.09** Invalidate CPU cache

### Original architecture / runtime

- [ ] **29.07** Validate server endpoints
- [ ] **29.08** Migrate old configuration
- [ ] **29.09** Inventory Carmilla cipher algorithm

### Expanded IDE / tools

- [ ] **20.04** Write stdin reliably
- [ ] **20.05** Capture stdout
- [ ] **20.06** Capture stderr

### Production release / services

- [ ] **16.07** Enforce concurrent request admission
- [ ] **16.08** Reject oversized payloads
- [ ] **16.09** Bound worker threads

## Kicker 05 — 15 targets

### REAP / REAPSELF

- [ ] **26.07** Validate tokenizer compatibility
- [ ] **26.08** Determine architecture
- [ ] **26.09** Choose CPU/Vulkan backend

### Deep2 / native compute

- [ ] **15.04** Identify GPT-OSS MoE
- [ ] **15.05** Identify SSM/Mamba topology
- [ ] **15.06** Validate tensor-name mapping

### Original architecture / runtime

- [ ] **04.10** Connect native emulator execution
- [ ] **04.11** Verify MASM symbol ownership
- [ ] **04.12** Connect GPU tensor consumption

### Expanded IDE / tools

- [ ] **21.04** Expose DOM title
- [ ] **21.05** Expose DOM body
- [ ] **21.06** Implement limited JS bridge

### Production release / services

- [ ] **17.07** Handle malformed JSON chunks
- [ ] **17.08** Cancel in-flight request
- [ ] **17.09** Reconnect after transport loss

## Kicker 06 — 15 targets

### REAP / REAPSELF

- [ ] **01.10** Bound transient scratch workspace
- [ ] **01.11** Enforce host-only Beaconism admission in memoryless mode
- [ ] **01.12** Release generation-qualified reservations on every exit

### Deep2 / native compute

- [ ] **02.07** Complete SSM causal convolution
- [ ] **02.08** Complete SSM recurrent update
- [ ] **02.09** Complete gated attention parity

### Beaconism / residency

- [ ] **03.10** Reject device-unsafe placement after quarantine
- [ ] **03.11** Recover only drained device generations
- [ ] **03.12** Track cross-GPU ownership and transfers

### Expanded IDE / tools

- [ ] **22.04** Reject stale screenshot
- [ ] **22.05** Preserve monitor geometry
- [ ] **22.06** Calibrate DPI scaling

### Production release / services

- [ ] **30.07** Enumerate linked native symbols
- [ ] **30.08** Identify reachable no-op stubs
- [ ] **30.09** Replace production placeholders

## Kicker 07 — 15 targets

### REAP / REAPSELF

- [ ] **10.10** Compare all entropy blocks to CPU
- [ ] **10.11** Investigate historical 563/566 failures
- [ ] **10.12** Prohibit silent CPU fallback in certified path

### Deep2 / native compute

- [ ] **07.07** Bound shader dispatch dimensions
- [ ] **07.08** Reject zero-size dispatch
- [ ] **07.09** Test 5632-to-32000 lm_head geometry

### Beaconism / residency

- [ ] **11.10** Rebalance after device loss
- [ ] **11.11** Verify single-GPU fallback quality
- [ ] **11.12** Run concurrent agent decode

### Original architecture / runtime

- [ ] **25.10** Connect DAP debugger
- [ ] **25.11** Connect IDE view
- [ ] **25.12** Integrate ROM model loader

### Production release / services

- [ ] **31.07** Record GPU submissions per token
- [ ] **31.08** Measure cache hit ratio
- [ ] **31.09** Measure reconstruction throughput

## Kicker 08 — 15 targets

### REAP / REAPSELF

- [ ] **24.10** Connect REAPSELF records
- [ ] **24.11** Connect Deep2 runtime
- [ ] **24.12** Support format migration

### Deep2 / native compute

- [ ] **08.07** Reject state dimension overflow
- [ ] **08.08** Support chunked prefill
- [ ] **08.09** Support token-by-token decode

### Beaconism / residency

- [ ] **13.10** Verify truncated-context policy
- [ ] **13.11** Verify dual-GPU KV owner
- [ ] **13.12** Test 100K-token metadata bounds

### Original architecture / runtime

- [ ] **14.10** Prevent duplicate streamed bytes
- [ ] **14.11** Verify server/client stream agreement
- [ ] **14.12** Compare reference token IDs

### Expanded IDE / tools

- [ ] **23.04** Expose configuration surface
- [ ] **23.05** Start and stop engine safely
- [ ] **23.06** Validate capture/display pipeline

## Kicker 09 — 15 targets

### Deep2 / native compute

- [ ] **09.07** Synchronize expert output reduction
- [ ] **09.08** Recover from injected device loss
- [ ] **09.09** Quarantine only failing GPU

### Beaconism / residency

- [ ] **27.10** Invalidate GPU residency
- [ ] **27.11** Coordinate active requests
- [ ] **27.12** Reject stale model identity

### Original architecture / runtime

- [ ] **29.10** Verify nonce uniqueness
- [ ] **29.11** Verify key lifecycle
- [ ] **29.12** Reject tampered encrypted package

### Expanded IDE / tools

- [ ] **28.04** Normalize UTF-8 input
- [ ] **28.05** Handle punctuation and pauses
- [ ] **28.06** Stream synthesized samples

### Production release / services

- [ ] **06.10** Build independently reproducible package
- [ ] **06.11** Inventory shipping binary dependencies
- [ ] **06.12** Capture dual-GPU hardware receipts

## Kicker 10 — 15 targets

### REAP / REAPSELF

- [ ] **26.10** Request residency admission
- [ ] **26.11** Report progress
- [ ] **26.12** Support cancellation

### Beaconism / residency

- [ ] **03.13** Prove no memoryless host-to-GPU spill
- [ ] **03.14** Stress concurrent session acquire/release
- [ ] **03.15** Certify live R9700/RX7800XT memory bounds

### Original architecture / runtime

- [ ] **04.13** Verify CPU/GPU architecture parity
- [ ] **04.14** Test source-independent runtime reload
- [ ] **04.15** Produce original architecture runtime certificate

### Expanded IDE / tools

- [ ] **05.07** Run DAP launch/step/stop smoke
- [ ] **05.08** Verify browser HTTPS and DOM
- [ ] **05.09** Verify workspace indexing and file search

### Production release / services

- [ ] **16.10** Provide model load/unload feedback
- [ ] **16.11** Enforce authentication on exposed ports
- [ ] **16.12** Validate tool-call responses

## Remaining 165 master targets

These are not waived or counted as finished. Continue in the master ledger: 01.13, 01.14, 01.15, 02.10, 02.11, 02.12, 02.13, 02.14, 02.15, 05.10, 05.11, 05.12, 05.13, 05.14, 05.15, 06.13, 06.14, 06.15, 07.10, 07.11, 07.12, 07.13, 07.14, 07.15, 08.10, 08.11, 08.12, 08.13, 08.14, 08.15, 09.10, 09.11, 09.12, 09.13, 09.14, 09.15, 10.13, 10.14, 10.15, 11.13, 11.14, 11.15, 12.07, 12.08, 12.09, 12.10, 12.11, 12.12, 12.13, 12.14, 12.15, 13.13, 13.14, 13.15, 14.13, 14.14, 14.15, 15.07, 15.08, 15.09, 15.10, 15.11, 15.12, 15.13, 15.14, 15.15, 16.13, 16.14, 16.15, 17.10, 17.11, 17.12, 17.13, 17.14, 17.15, 18.07, 18.08, 18.09, 18.10, 18.11, 18.12, 18.13, 18.14, 18.15, 19.07, 19.08, 19.09, 19.10, 19.11, 19.12, 19.13, 19.14, 19.15, 20.07, 20.08, 20.09, 20.10, 20.11, 20.12, 20.13, 20.14, 20.15, 21.07, 21.08, 21.09, 21.10, 21.11, 21.12, 21.13, 21.14, 21.15, 22.07, 22.08, 22.09, 22.10, 22.11, 22.12, 22.13, 22.14, 22.15, 23.07, 23.08, 23.09, 23.10, 23.11, 23.12, 23.13, 23.14, 23.15, 24.13, 24.14, 24.15, 25.13, 25.14, 25.15, 26.13, 26.14, 26.15, 27.13, 27.14, 27.15, 28.07, 28.08, 28.09, 28.10, 28.11, 28.12, 28.13, 28.14, 28.15, 29.13, 29.14, 29.15, 30.10, 30.11, 30.12, 30.13, 30.14, 30.15, 31.10, 31.11, 31.12, 31.13, 31.14, 31.15.
