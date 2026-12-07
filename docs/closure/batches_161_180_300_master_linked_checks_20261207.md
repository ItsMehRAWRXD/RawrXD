# Wave 22 — B161–B180: 10 primary + 10 kicker, 300 canonical finishers

Every checkbox below is an **unverified release acceptance target** copied exactly from the authoritative [465-target master](./31_batch_465_target_ledger_20261207.md). These 300 IDs are unique **within this wave**, not additive to the existing 465 unique requirements. New source features require implementation and separately recorded tests. **CERTIFIED=0; PROMOTE=0.**

## Six-ledger 3/15 first finisher map

| Ledger | Three first finishers, linked to master IDs |
| --- | --- |
| REAPSELF | W161.01 ↔ 01.01: Prove package-only reconstruction with original GGUF absent; W161.02 ↔ 01.02: Confirm RAW and ZERO codec byte parity; W161.03 ↔ 01.03: Confirm CONSTANT and REPEAT codec byte parity |
| Deep2 | W162.01 ↔ 02.01: Capture CPU reference prefill logits; W162.02 ↔ 02.02: Capture native prefill logits; W162.03 ↔ 02.03: Report first-divergent token/op |
| Beaconism | W163.01 ↔ 03.01: Enforce generation-qualified admission/release; W163.02 ↔ 03.02: Reject stale/double lease release; W163.03 ↔ 03.03: Coalesce same-tensor concurrent acquisitions |
| Original architecture | W164.01 ↔ 04.01: Use actual immutable file-backed tensor bytes; W164.02 ↔ 04.02: Enforce transactional patch publication; W164.03 ↔ 04.03: Reconstruct base before patch reapply |
| Expanded IDE | W165.01 ↔ 05.01: Preserve dirty-state across failed save; W165.02 ↔ 05.02: Restore active tab selection on load failure; W165.03 ↔ 05.03: Validate all tab identity boundaries |
| Production release | W166.01 ↔ 06.01: Parse-check release verification scripts; W166.02 ↔ 06.02: Reject certification without source SHA; W166.03 ↔ 06.03: Verify receipt-to-source identity |

## Receipt and admission rule

Mark no item complete until the matching **immutable source SHA**, relevant **binary/package SHA-256**, actual **native CTest or Windows GUI or AMD hardware receipt**, and truthful failure/fallback status are present. A branch, commit, planned item, queued CI, mocked device, or mere source-text grep cannot satisfy physical release certification.

## Batch 161 / primary — REAPSELF (primary/kicker ledger)

- [ ] **W161.01** [master:01.01] Prove package-only reconstruction with original GGUF absent
- [ ] **W161.02** [master:01.02] Confirm RAW and ZERO codec byte parity
- [ ] **W161.03** [master:01.03] Confirm CONSTANT and REPEAT codec byte parity
- [ ] **W161.04** [master:01.04] Confirm DICTIONARY reference bounds
- [ ] **W161.05** [master:01.05] Confirm BITPACK and DELTA parity
- [ ] **W161.06** [master:01.06] Confirm RLE and LZ parity
- [ ] **W161.07** [master:01.07] Prove range-entropy decoder exactness
- [ ] **W161.08** [master:01.08] Verify GPU Fenwick decoder against CPU on every record
- [ ] **W161.09** [master:01.09] Reject corrupt record before output publication
- [ ] **W161.10** [master:01.10] Bound transient scratch workspace
- [ ] **W161.11** [master:01.11] Enforce host-only Beaconism admission in memoryless mode
- [ ] **W161.12** [master:01.12] Release generation-qualified reservations on every exit
- [ ] **W161.13** [master:01.13] Verify package identity and L2 checksums
- [ ] **W161.14** [master:01.14] Connect device-resident reconstruction to consumers
- [ ] **W161.15** [master:01.15] Produce reproducible standalone REAPSELF certificate

**Exit:** independently verifiable implementation evidence for the exact master requirement, and real hardware where required.

## Batch 162 / primary — Deep2 (primary/kicker ledger)

- [ ] **W162.01** [master:02.01] Capture CPU reference prefill logits
- [ ] **W162.02** [master:02.02] Capture native prefill logits
- [ ] **W162.03** [master:02.03] Report first-divergent token/op
- [ ] **W162.04** [master:02.04] Verify Q4_K lm_head GEMV parity
- [ ] **W162.05** [master:02.05] Verify Q6_K dequant/GEMV parity
- [ ] **W162.06** [master:02.06] Verify MXFP4 router/expert parity
- [ ] **W162.07** [master:02.07] Complete SSM causal convolution
- [ ] **W162.08** [master:02.08] Complete SSM recurrent update
- [ ] **W162.09** [master:02.09] Complete gated attention parity
- [ ] **W162.10** [master:02.10] Enable safe native Vulkan MoE routing
- [ ] **W162.11** [master:02.11] Prove persistent KV read/write ownership
- [ ] **W162.12** [master:02.12] Verify multistep prefill-to-decode parity
- [ ] **W162.13** [master:02.13] Sustain dual-GPU decoding without fallback
- [ ] **W162.14** [master:02.14] Measure decode TPS and memory at fixed SHA
- [ ] **W162.15** [master:02.15] Issue R19/R20 native runtime acceptance receipts

**Exit:** independently verifiable implementation evidence for the exact master requirement, and real hardware where required.

## Batch 163 / primary — Beaconism (primary/kicker ledger)

- [ ] **W163.01** [master:03.01] Enforce generation-qualified admission/release
- [ ] **W163.02** [master:03.02] Reject stale/double lease release
- [ ] **W163.03** [master:03.03] Coalesce same-tensor concurrent acquisitions
- [ ] **W163.04** [master:03.04] Preserve pinned residency through eviction
- [ ] **W163.05** [master:03.05] Bound prefetch queue and cancellation
- [ ] **W163.06** [master:03.06] Drain shutdown futures before destruction
- [ ] **W163.07** [master:03.07] Verify reentrant observer callbacks
- [ ] **W163.08** [master:03.08] Account RAM alignment and mapped bytes
- [ ] **W163.09** [master:03.09] Account external GPU reservations
- [ ] **W163.10** [master:03.10] Reject device-unsafe placement after quarantine
- [ ] **W163.11** [master:03.11] Recover only drained device generations
- [ ] **W163.12** [master:03.12] Track cross-GPU ownership and transfers
- [ ] **W163.13** [master:03.13] Prove no memoryless host-to-GPU spill
- [ ] **W163.14** [master:03.14] Stress concurrent session acquire/release
- [ ] **W163.15** [master:03.15] Certify live R9700/RX7800XT memory bounds

**Exit:** independently verifiable implementation evidence for the exact master requirement, and real hardware where required.

## Batch 164 / primary — Original Architecture (primary/kicker ledger)

- [ ] **W164.01** [master:04.01] Use actual immutable file-backed tensor bytes
- [ ] **W164.02** [master:04.02] Enforce transactional patch publication
- [ ] **W164.03** [master:04.03] Reconstruct base before patch reapply
- [ ] **W164.04** [master:04.04] Check patch toggle and removal rollback
- [ ] **W164.05** [master:04.05] Bound base-plus-patch-plus-staging memory
- [ ] **W164.06** [master:04.06] Resolve real native backend entrypoints
- [ ] **W164.07** [master:04.07] Exclude archived linker stubs
- [ ] **W164.08** [master:04.08] Validate model architecture metadata
- [ ] **W164.09** [master:04.09] Connect canonical REAP ROM loader
- [ ] **W164.10** [master:04.10] Connect native emulator execution
- [ ] **W164.11** [master:04.11] Verify MASM symbol ownership
- [ ] **W164.12** [master:04.12] Connect GPU tensor consumption
- [ ] **W164.13** [master:04.13] Verify CPU/GPU architecture parity
- [ ] **W164.14** [master:04.14] Test source-independent runtime reload
- [ ] **W164.15** [master:04.15] Produce original architecture runtime certificate

**Exit:** independently verifiable implementation evidence for the exact master requirement, and real hardware where required.

## Batch 165 / primary — Expanded IDE (primary/kicker ledger)

- [ ] **W165.01** [master:05.01] Preserve dirty-state across failed save
- [ ] **W165.02** [master:05.02] Restore active tab selection on load failure
- [ ] **W165.03** [master:05.03] Validate all tab identity boundaries
- [ ] **W165.04** [master:05.04] Recover UTF-8 and unsaved document sessions
- [ ] **W165.05** [master:05.05] Test canonical GUI launcher from clean checkout
- [ ] **W165.06** [master:05.06] Run Win32 terminal lifecycle smoke
- [ ] **W165.07** [master:05.07] Run DAP launch/step/stop smoke
- [ ] **W165.08** [master:05.08] Verify browser HTTPS and DOM
- [ ] **W165.09** [master:05.09] Verify workspace indexing and file search
- [ ] **W165.10** [master:05.10] Verify model selector and backend discovery
- [ ] **W165.11** [master:05.11] Verify agent tool permissions and cancellation
- [ ] **W165.12** [master:05.12] Connect Sunshine lifecycle to IDE
- [ ] **W165.13** [master:05.13] Connect ScreenPilot vision inference
- [ ] **W165.14** [master:05.14] Run repeated IDE cold-start and shutdown
- [ ] **W165.15** [master:05.15] Certify editor+AI+agent E2E workflow

**Exit:** independently verifiable implementation evidence for the exact master requirement, and real hardware where required.

## Batch 166 / primary — Production Release (primary/kicker ledger)

- [ ] **W166.01** [master:06.01] Parse-check release verification scripts
- [ ] **W166.02** [master:06.02] Reject certification without source SHA
- [ ] **W166.03** [master:06.03] Verify receipt-to-source identity
- [ ] **W166.04** [master:06.04] Check artifact length, checksum and mutation
- [ ] **W166.05** [master:06.05] Preserve failed-job logs
- [ ] **W166.06** [master:06.06] Generate CTest JUnit artifacts
- [ ] **W166.07** [master:06.07] Build Win32 native Release cleanly
- [ ] **W166.08** [master:06.08] Build Linux reference closure targets
- [ ] **W166.09** [master:06.09] Detect unresolved symbols and no-op stubs
- [ ] **W166.10** [master:06.10] Build independently reproducible package
- [ ] **W166.11** [master:06.11] Inventory shipping binary dependencies
- [ ] **W166.12** [master:06.12] Capture dual-GPU hardware receipts
- [ ] **W166.13** [master:06.13] Perform clean-machine installer smoke
- [ ] **W166.14** [master:06.14] Freeze signed release manifest and hashes
- [ ] **W166.15** [master:06.15] Publish only after all mandatory gates PASS

**Exit:** independently verifiable implementation evidence for the exact master requirement, and real hardware where required.

## Batch 167 / primary — Vulkan Q4/Q6 GEMV (25-wave expansion)

- [ ] **W167.01** [master:07.01] Enumerate R9700 and RX7800XT physical adapters
- [ ] **W167.02** [master:07.02] Verify PCI and vendor identity
- [ ] **W167.03** [master:07.03] Validate Q4_K packed block geometry
- [ ] **W167.04** [master:07.04] Verify Q4_K block-wise dot products
- [ ] **W167.05** [master:07.05] Validate Q6_K scales and zero points
- [ ] **W167.06** [master:07.06] Compare Vulkan GEMV output to scalar CPU
- [ ] **W167.07** [master:07.07] Bound shader dispatch dimensions
- [ ] **W167.08** [master:07.08] Reject zero-size dispatch
- [ ] **W167.09** [master:07.09] Test 5632-to-32000 lm_head geometry
- [ ] **W167.10** [master:07.10] Isolate first divergent reduction op
- [ ] **W167.11** [master:07.11] Validate accumulator precision
- [ ] **W167.12** [master:07.12] Test descriptor lifetime across dispatch
- [ ] **W167.13** [master:07.13] Test async fence completion
- [ ] **W167.14** [master:07.14] Benchmark warm/cold GPU decode
- [ ] **W167.15** [master:07.15] Publish Q4/Q6 GPU parity receipt

**Exit:** independently verifiable implementation evidence for the exact master requirement, and real hardware where required.

## Batch 168 / primary — SSM/Mamba Kernels (25-wave expansion)

- [ ] **W168.01** [master:08.01] Discover SSM architecture in model metadata
- [ ] **W168.02** [master:08.02] Map input projection tensor shapes
- [ ] **W168.03** [master:08.03] Implement depthwise causal conv1d
- [ ] **W168.04** [master:08.04] Verify convolution padding boundaries
- [ ] **W168.05** [master:08.05] Verify recurrent scan state
- [ ] **W168.06** [master:08.06] Handle state reset on new request
- [ ] **W168.07** [master:08.07] Reject state dimension overflow
- [ ] **W168.08** [master:08.08] Support chunked prefill
- [ ] **W168.09** [master:08.09] Support token-by-token decode
- [ ] **W168.10** [master:08.10] Synchronize SSM buffers with KV path
- [ ] **W168.11** [master:08.11] Compare CPU and GPU SSM outputs
- [ ] **W168.12** [master:08.12] Test two concurrent SSM sessions
- [ ] **W168.13** [master:08.13] Test cancellation mid-scan
- [ ] **W168.14** [master:08.14] Measure SSM throughput
- [ ] **W168.15** [master:08.15] Publish SSM GPU certificate

**Exit:** independently verifiable implementation evidence for the exact master requirement, and real hardware where required.

## Batch 169 / primary — Native MoE Stability (25-wave expansion)

- [ ] **W169.01** [master:09.01] Validate expert count and active-expert metadata
- [ ] **W169.02** [master:09.02] Compare router top-k indices
- [ ] **W169.03** [master:09.03] Verify expert weight quantization
- [ ] **W169.04** [master:09.04] Implement safe expert GEMV dispatch
- [ ] **W169.05** [master:09.05] Verify routing permutation
- [ ] **W169.06** [master:09.06] Implement bounded dispatch batching
- [ ] **W169.07** [master:09.07] Synchronize expert output reduction
- [ ] **W169.08** [master:09.08] Recover from injected device loss
- [ ] **W169.09** [master:09.09] Quarantine only failing GPU
- [ ] **W169.10** [master:09.10] Free stale command buffers
- [ ] **W169.11** [master:09.11] Recompute state after fallback
- [ ] **W169.12** [master:09.12] Test 24/128 expert reduction semantics
- [ ] **W169.13** [master:09.13] Compare original/reduced coherent generation
- [ ] **W169.14** [master:09.14] Run 1K-token MoE endurance
- [ ] **W169.15** [master:09.15] Publish device-loss-free MoE receipt

**Exit:** independently verifiable implementation evidence for the exact master requirement, and real hardware where required.

## Batch 170 / primary — GPU Entropy Decoder (25-wave expansion)

- [ ] **W170.01** [master:10.01] Freeze CPU range-coder golden vectors
- [ ] **W170.02** [master:10.02] Validate Fenwick update arithmetic
- [ ] **W170.03** [master:10.03] Match Fenwick rescale threshold
- [ ] **W170.04** [master:10.04] Verify initial range-code bytes
- [ ] **W170.05** [master:10.05] Verify cumulative model lookup
- [ ] **W170.06** [master:10.06] Verify bitstream termination
- [ ] **W170.07** [master:10.07] Validate GPU block offsets
- [ ] **W170.08** [master:10.08] Reject truncated block transfer
- [ ] **W170.09** [master:10.09] Handle GPU decoder cancellation
- [ ] **W170.10** [master:10.10] Compare all entropy blocks to CPU
- [ ] **W170.11** [master:10.11] Investigate historical 563/566 failures
- [ ] **W170.12** [master:10.12] Prohibit silent CPU fallback in certified path
- [ ] **W170.13** [master:10.13] Reduce decoded host staging
- [ ] **W170.14** [master:10.14] Verify GPU lease handoff
- [ ] **W170.15** [master:10.15] Publish full-parity entropy receipt

**Exit:** independently verifiable implementation evidence for the exact master requirement, and real hardware where required.

## Batch 171 / kicker — Dual GPU Placement (25-wave expansion)

- [ ] **W171.01** [master:11.01] Record exact physical GPU identities
- [ ] **W171.02** [master:11.02] Assign layers by available VRAM
- [ ] **W171.03** [master:11.03] Enforce per-device residency limits
- [ ] **W171.04** [master:11.04] Avoid duplicate tensor uploads
- [ ] **W171.05** [master:11.05] Bind KV buffers to owning device
- [ ] **W171.06** [master:11.06] Synchronize cross-device transfers
- [ ] **W171.07** [master:11.07] Track command-buffer ownership
- [ ] **W171.08** [master:11.08] Test draft/target split
- [ ] **W171.09** [master:11.09] Test device-specific quarantine
- [ ] **W171.10** [master:11.10] Rebalance after device loss
- [ ] **W171.11** [master:11.11] Verify single-GPU fallback quality
- [ ] **W171.12** [master:11.12] Run concurrent agent decode
- [ ] **W171.13** [master:11.13] Measure dual-GPU throughput
- [ ] **W171.14** [master:11.14] Measure transfer overhead
- [ ] **W171.15** [master:11.15] Issue dual-GPU acceptance receipt

**Exit:** independently verifiable implementation evidence for the exact master requirement, and real hardware where required.

## Batch 172 / kicker — CPU Reference Backend (25-wave expansion)

- [ ] **W172.01** [master:12.01] Choose deterministic scalar baseline
- [ ] **W172.02** [master:12.02] Validate Q4_K unpacking
- [ ] **W172.03** [master:12.03] Validate Q6_K unpacking
- [ ] **W172.04** [master:12.04] Validate MXFP4 decoding
- [ ] **W172.05** [master:12.05] Verify norm operations
- [ ] **W172.06** [master:12.06] Verify attention score and softmax
- [ ] **W172.07** [master:12.07] Verify RoPE positions
- [ ] **W172.08** [master:12.08] Verify MoE router and expert GEMV
- [ ] **W172.09** [master:12.09] Verify SSM state updates
- [ ] **W172.10** [master:12.10] Verify entropy decode reference
- [ ] **W172.11** [master:12.11] Verify tokenizer encode/decode
- [ ] **W172.12** [master:12.12] Measure thread scaling
- [ ] **W172.13** [master:12.13] Detect nonfinite logits
- [ ] **W172.14** [master:12.14] Check CPU fallback ownership
- [ ] **W172.15** [master:12.15] Publish scalar reference hash

**Exit:** independently verifiable implementation evidence for the exact master requirement, and real hardware where required.

## Batch 173 / kicker — KV Cache & Sessions (25-wave expansion)

- [ ] **W173.01** [master:13.01] Reset KV metadata on new request
- [ ] **W173.02** [master:13.02] Reject overflow at max position
- [ ] **W173.03** [master:13.03] Isolate concurrent session KV
- [ ] **W173.04** [master:13.04] Validate prefill-to-decode handoff
- [ ] **W173.05** [master:13.05] Test per-token KV append
- [ ] **W173.06** [master:13.06] Test attention over cached keys
- [ ] **W173.07** [master:13.07] Test cache layout across GQA heads
- [ ] **W173.08** [master:13.08] Handle cancellation cleanup
- [ ] **W173.09** [master:13.09] Handle unload/reload cleanup
- [ ] **W173.10** [master:13.10] Verify truncated-context policy
- [ ] **W173.11** [master:13.11] Verify dual-GPU KV owner
- [ ] **W173.12** [master:13.12] Test 100K-token metadata bounds
- [ ] **W173.13** [master:13.13] Compare GPU/CPU cache parity
- [ ] **W173.14** [master:13.14] Stress 1000 session reuses
- [ ] **W173.15** [master:13.15] Publish KV lifecycle receipt

**Exit:** independently verifiable implementation evidence for the exact master requirement, and real hardware where required.

## Batch 174 / kicker — Tokenizer & Streaming (25-wave expansion)

- [ ] **W174.01** [master:14.01] Parse tokenizer metadata safely
- [ ] **W174.02** [master:14.02] Validate vocabulary size
- [ ] **W174.03** [master:14.03] Preserve architecture special tokens
- [ ] **W174.04** [master:14.04] Handle Harmony and plain templates
- [ ] **W174.05** [master:14.05] Verify token-to-byte decode
- [ ] **W174.06** [master:14.06] Handle split UTF-8 sequences
- [ ] **W174.07** [master:14.07] Reject invalid continuation bytes
- [ ] **W174.08** [master:14.08] Handle cancellation mid-codepoint
- [ ] **W174.09** [master:14.09] Apply EOS and stop sequences
- [ ] **W174.10** [master:14.10] Prevent duplicate streamed bytes
- [ ] **W174.11** [master:14.11] Verify server/client stream agreement
- [ ] **W174.12** [master:14.12] Compare reference token IDs
- [ ] **W174.13** [master:14.13] Test troublesome model templates
- [ ] **W174.14** [master:14.14] Run long Unicode generation
- [ ] **W174.15** [master:14.15] Publish tokenizer acceptance

**Exit:** independently verifiable implementation evidence for the exact master requirement, and real hardware where required.

## Batch 175 / kicker — Architecture Support Matrix (25-wave expansion)

- [ ] **W175.01** [master:15.01] Identify supported dense GPT model
- [ ] **W175.02** [master:15.02] Identify Llama/Qwen attention
- [ ] **W175.03** [master:15.03] Identify Nemotron hybrid blocks
- [ ] **W175.04** [master:15.04] Identify GPT-OSS MoE
- [ ] **W175.05** [master:15.05] Identify SSM/Mamba topology
- [ ] **W175.06** [master:15.06] Validate tensor-name mapping
- [ ] **W175.07** [master:15.07] Validate head count and GQA factors
- [ ] **W175.08** [master:15.08] Validate layer index bounds
- [ ] **W175.09** [master:15.09] Validate FFN dimensions
- [ ] **W175.10** [master:15.10] Reject unsupported metadata explicitly
- [ ] **W175.11** [master:15.11] Load known reference prompts
- [ ] **W175.12** [master:15.12] Compare CPU logits
- [ ] **W175.13** [master:15.13] Compare Vulkan logits
- [ ] **W175.14** [master:15.14] Record per-family limitations
- [ ] **W175.15** [master:15.15] Publish architecture support matrix

**Exit:** independently verifiable implementation evidence for the exact master requirement, and real hardware where required.

## Batch 176 / kicker — Local API Server (25-wave expansion)

- [ ] **W176.01** [master:16.01] Bind loopback server lifecycle
- [ ] **W176.02** [master:16.02] Implement model listing
- [ ] **W176.03** [master:16.03] Validate completion request JSON
- [ ] **W176.04** [master:16.04] Validate chat template selection
- [ ] **W176.05** [master:16.05] Stream valid SSE events
- [ ] **W176.06** [master:16.06] Handle cancellation/disconnect
- [ ] **W176.07** [master:16.07] Enforce concurrent request admission
- [ ] **W176.08** [master:16.08] Reject oversized payloads
- [ ] **W176.09** [master:16.09] Bound worker threads
- [ ] **W176.10** [master:16.10] Provide model load/unload feedback
- [ ] **W176.11** [master:16.11] Enforce authentication on exposed ports
- [ ] **W176.12** [master:16.12] Validate tool-call responses
- [ ] **W176.13** [master:16.13] Handle request timeouts
- [ ] **W176.14** [master:16.14] Run sustained 100-client test
- [ ] **W176.15** [master:16.15] Publish server compatibility receipt

**Exit:** independently verifiable implementation evidence for the exact master requirement, and real hardware where required.

## Batch 177 / kicker — Colibri Provider (25-wave expansion)

- [ ] **W177.01** [master:17.01] Discover local provider endpoint
- [ ] **W177.02** [master:17.02] Validate model listing schema
- [ ] **W177.03** [master:17.03] Select provider model
- [ ] **W177.04** [master:17.04] Forward generation request
- [ ] **W177.05** [master:17.05] Receive streaming SSE
- [ ] **W177.06** [master:17.06] Handle empty chunks
- [ ] **W177.07** [master:17.07] Handle malformed JSON chunks
- [ ] **W177.08** [master:17.08] Cancel in-flight request
- [ ] **W177.09** [master:17.09] Reconnect after transport loss
- [ ] **W177.10** [master:17.10] Enforce timeout
- [ ] **W177.11** [master:17.11] Prevent duplicate emitted tokens
- [ ] **W177.12** [master:17.12] Expose provider health to UI
- [ ] **W177.13** [master:17.13] Integrate agent execution
- [ ] **W177.14** [master:17.14] Record provider fallback reason
- [ ] **W177.15** [master:17.15] Publish Colibri E2E receipt

**Exit:** independently verifiable implementation evidence for the exact master requirement, and real hardware where required.

## Batch 178 / kicker — Agentic Runtime (25-wave expansion)

- [ ] **W178.01** [master:18.01] Validate tool schema
- [ ] **W178.02** [master:18.02] Check tool permission policy
- [ ] **W178.03** [master:18.03] Bind authorized model endpoint
- [ ] **W178.04** [master:18.04] Track per-agent conversation
- [ ] **W178.05** [master:18.05] Constrain tool recursion
- [ ] **W178.06** [master:18.06] Capture stdout/stderr separately
- [ ] **W178.07** [master:18.07] Return exact process exit code
- [ ] **W178.08** [master:18.08] Apply tool-call timeout
- [ ] **W178.09** [master:18.09] Cancel spawned commands
- [ ] **W178.10** [master:18.10] Prevent stale result reuse
- [ ] **W178.11** [master:18.11] Support workspace file operations
- [ ] **W178.12** [master:18.12] Support browser and debugger tools
- [ ] **W178.13** [master:18.13] Test repeated tool-failure recovery
- [ ] **W178.14** [master:18.14] Benchmark cold and warm runs
- [ ] **W178.15** [master:18.15] Publish agent reliability receipt

**Exit:** independently verifiable implementation evidence for the exact master requirement, and real hardware where required.

## Batch 179 / kicker — Debug Adapter (DAP) (25-wave expansion)

- [ ] **W179.01** [master:19.01] Launch debug adapter process
- [ ] **W179.02** [master:19.02] Attach when advertised
- [ ] **W179.03** [master:19.03] Set and clear breakpoints
- [ ] **W179.04** [master:19.04] Verify conditional breakpoint handling
- [ ] **W179.05** [master:19.05] Step over
- [ ] **W179.06** [master:19.06] Step into
- [ ] **W179.07** [master:19.07] Step out
- [ ] **W179.08** [master:19.08] Pause and continue
- [ ] **W179.09** [master:19.09] Inspect stack frames
- [ ] **W179.10** [master:19.10] Inspect variables and threads
- [ ] **W179.11** [master:19.11] Capture debugger stdout/stderr
- [ ] **W179.12** [master:19.12] Propagate target exit status
- [ ] **W179.13** [master:19.13] Restart debug session
- [ ] **W179.14** [master:19.14] Clean stale debug resources
- [ ] **W179.15** [master:19.15] Publish DAP integration receipt

**Exit:** independently verifiable implementation evidence for the exact master requirement, and real hardware where required.

## Batch 180 / kicker — Integrated Terminal (25-wave expansion)

- [ ] **W180.01** [master:20.01] Create native child process
- [ ] **W180.02** [master:20.02] Apply requested cwd
- [ ] **W180.03** [master:20.03] Inject environment block
- [ ] **W180.04** [master:20.04] Write stdin reliably
- [ ] **W180.05** [master:20.05] Capture stdout
- [ ] **W180.06** [master:20.06] Capture stderr
- [ ] **W180.07** [master:20.07] Report exact exit code
- [ ] **W180.08** [master:20.08] Support Unicode output
- [ ] **W180.09** [master:20.09] Cancel active command
- [ ] **W180.10** [master:20.10] Terminate orphan child
- [ ] **W180.11** [master:20.11] Resize terminal viewport
- [ ] **W180.12** [master:20.12] Select shell profile
- [ ] **W180.13** [master:20.13] Reopen terminal session
- [ ] **W180.14** [master:20.14] Stress repeated command execution
- [ ] **W180.15** [master:20.15] Publish terminal acceptance

**Exit:** independently verifiable implementation evidence for the exact master requirement, and real hardware where required.
