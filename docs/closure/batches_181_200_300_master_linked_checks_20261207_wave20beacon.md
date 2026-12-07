# RawrXD Wave 20: B181–200, 300 cross-referenced execution checks

This document is **an execution rotation, not 300 new defects or implemented features**. All 300 checks map to distinct entries from the original 465-target ledger. Their source-of-truth descriptions are preserved verbatim. First six batches cover six principal ledgers; the remaining fourteen cover existing unsatisfied master categories. `PROMOTE=0` until independently certified.

## Initial 3/15 per principal ledger

| Ledger | Required first three source targets |
|---|---|
| REAPSELF source-independent package | W181.01 ↔ 01.01 Prove package-only reconstruction with original GGUF absent; W181.02 ↔ 01.02 Confirm RAW and ZERO codec byte parity; W181.03 ↔ 01.03 Confirm CONSTANT and REPEAT codec byte parity |
| Deep2 CPU/GPU parity | W182.01 ↔ 02.01 Capture CPU reference prefill logits; W182.02 ↔ 02.02 Capture native prefill logits; W182.03 ↔ 02.03 Report first-divergent token/op |
| Beaconism generation-safe memoryless | W183.01 ↔ 03.01 Enforce generation-qualified admission/release; W183.02 ↔ 03.02 Reject stale/double lease release; W183.03 ↔ 03.03 Coalesce same-tensor concurrent acquisitions |
| Original architecture | W184.01 ↔ 04.01 Use actual immutable file-backed tensor bytes; W184.02 ↔ 04.02 Enforce transactional patch publication; W184.03 ↔ 04.03 Reconstruct base before patch reapply |
| Expanded native IDE | W185.01 ↔ 05.01 Preserve dirty-state across failed save; W185.02 ↔ 05.02 Restore active tab selection on load failure; W185.03 ↔ 05.03 Validate all tab identity boundaries |
| Production release | W186.01 ↔ 06.01 Parse-check release verification scripts; W186.02 ↔ 06.02 Reject certification without source SHA; W186.03 ↔ 06.03 Verify receipt-to-source identity |

## Evidence boundary

Source-target checkboxes may be completed only with exact source SHA, native test name, command, raw output, runtime binary and model identity when applicable, and physical Windows/R9700/7800XT evidence for GUI/GPU gates. Multiple waves rechecking one master ID cannot count as multiple implemented features.

## Batch 181 / primary — REAPSELF source-independent package

- [ ] **W181.01** [master:01.01] Prove package-only reconstruction with original GGUF absent
- [ ] **W181.02** [master:01.02] Confirm RAW and ZERO codec byte parity
- [ ] **W181.03** [master:01.03] Confirm CONSTANT and REPEAT codec byte parity
- [ ] **W181.04** [master:01.04] Confirm DICTIONARY reference bounds
- [ ] **W181.05** [master:01.05] Confirm BITPACK and DELTA parity
- [ ] **W181.06** [master:01.06] Confirm RLE and LZ parity
- [ ] **W181.07** [master:01.07] Prove range-entropy decoder exactness
- [ ] **W181.08** [master:01.08] Verify GPU Fenwick decoder against CPU on every record
- [ ] **W181.09** [master:01.09] Reject corrupt record before output publication
- [ ] **W181.10** [master:01.10] Bound transient scratch workspace
- [ ] **W181.11** [master:01.11] Enforce host-only Beaconism admission in memoryless mode
- [ ] **W181.12** [master:01.12] Release generation-qualified reservations on every exit
- [ ] **W181.13** [master:01.13] Verify package identity and L2 checksums
- [ ] **W181.14** [master:01.14] Connect device-resident reconstruction to consumers
- [ ] **W181.15** [master:01.15] Produce reproducible standalone REAPSELF certificate

Exit: code+test+receipt all at same immutable source SHA, real native AMD/Windows evidence where required.

## Batch 182 / primary — Deep2 CPU/GPU parity

- [ ] **W182.01** [master:02.01] Capture CPU reference prefill logits
- [ ] **W182.02** [master:02.02] Capture native prefill logits
- [ ] **W182.03** [master:02.03] Report first-divergent token/op
- [ ] **W182.04** [master:02.04] Verify Q4_K lm_head GEMV parity
- [ ] **W182.05** [master:02.05] Verify Q6_K dequant/GEMV parity
- [ ] **W182.06** [master:02.06] Verify MXFP4 router/expert parity
- [ ] **W182.07** [master:02.07] Complete SSM causal convolution
- [ ] **W182.08** [master:02.08] Complete SSM recurrent update
- [ ] **W182.09** [master:02.09] Complete gated attention parity
- [ ] **W182.10** [master:02.10] Enable safe native Vulkan MoE routing
- [ ] **W182.11** [master:02.11] Prove persistent KV read/write ownership
- [ ] **W182.12** [master:02.12] Verify multistep prefill-to-decode parity
- [ ] **W182.13** [master:02.13] Sustain dual-GPU decoding without fallback
- [ ] **W182.14** [master:02.14] Measure decode TPS and memory at fixed SHA
- [ ] **W182.15** [master:02.15] Issue R19/R20 native runtime acceptance receipts

Exit: code+test+receipt all at same immutable source SHA, real native AMD/Windows evidence where required.

## Batch 183 / primary — Beaconism generation-safe memoryless

- [ ] **W183.01** [master:03.01] Enforce generation-qualified admission/release
- [ ] **W183.02** [master:03.02] Reject stale/double lease release
- [ ] **W183.03** [master:03.03] Coalesce same-tensor concurrent acquisitions
- [ ] **W183.04** [master:03.04] Preserve pinned residency through eviction
- [ ] **W183.05** [master:03.05] Bound prefetch queue and cancellation
- [ ] **W183.06** [master:03.06] Drain shutdown futures before destruction
- [ ] **W183.07** [master:03.07] Verify reentrant observer callbacks
- [ ] **W183.08** [master:03.08] Account RAM alignment and mapped bytes
- [ ] **W183.09** [master:03.09] Account external GPU reservations
- [ ] **W183.10** [master:03.10] Reject device-unsafe placement after quarantine
- [ ] **W183.11** [master:03.11] Recover only drained device generations
- [ ] **W183.12** [master:03.12] Track cross-GPU ownership and transfers
- [ ] **W183.13** [master:03.13] Prove no memoryless host-to-GPU spill
- [ ] **W183.14** [master:03.14] Stress concurrent session acquire/release
- [ ] **W183.15** [master:03.15] Certify live R9700/RX7800XT memory bounds

Exit: code+test+receipt all at same immutable source SHA, real native AMD/Windows evidence where required.

## Batch 184 / primary — Original architecture

- [ ] **W184.01** [master:04.01] Use actual immutable file-backed tensor bytes
- [ ] **W184.02** [master:04.02] Enforce transactional patch publication
- [ ] **W184.03** [master:04.03] Reconstruct base before patch reapply
- [ ] **W184.04** [master:04.04] Check patch toggle and removal rollback
- [ ] **W184.05** [master:04.05] Bound base-plus-patch-plus-staging memory
- [ ] **W184.06** [master:04.06] Resolve real native backend entrypoints
- [ ] **W184.07** [master:04.07] Exclude archived linker stubs
- [ ] **W184.08** [master:04.08] Validate model architecture metadata
- [ ] **W184.09** [master:04.09] Connect canonical REAP ROM loader
- [ ] **W184.10** [master:04.10] Connect native emulator execution
- [ ] **W184.11** [master:04.11] Verify MASM symbol ownership
- [ ] **W184.12** [master:04.12] Connect GPU tensor consumption
- [ ] **W184.13** [master:04.13] Verify CPU/GPU architecture parity
- [ ] **W184.14** [master:04.14] Test source-independent runtime reload
- [ ] **W184.15** [master:04.15] Produce original architecture runtime certificate

Exit: code+test+receipt all at same immutable source SHA, real native AMD/Windows evidence where required.

## Batch 185 / primary — Expanded native IDE

- [ ] **W185.01** [master:05.01] Preserve dirty-state across failed save
- [ ] **W185.02** [master:05.02] Restore active tab selection on load failure
- [ ] **W185.03** [master:05.03] Validate all tab identity boundaries
- [ ] **W185.04** [master:05.04] Recover UTF-8 and unsaved document sessions
- [ ] **W185.05** [master:05.05] Test canonical GUI launcher from clean checkout
- [ ] **W185.06** [master:05.06] Run Win32 terminal lifecycle smoke
- [ ] **W185.07** [master:05.07] Run DAP launch/step/stop smoke
- [ ] **W185.08** [master:05.08] Verify browser HTTPS and DOM
- [ ] **W185.09** [master:05.09] Verify workspace indexing and file search
- [ ] **W185.10** [master:05.10] Verify model selector and backend discovery
- [ ] **W185.11** [master:05.11] Verify agent tool permissions and cancellation
- [ ] **W185.12** [master:05.12] Connect Sunshine lifecycle to IDE
- [ ] **W185.13** [master:05.13] Connect ScreenPilot vision inference
- [ ] **W185.14** [master:05.14] Run repeated IDE cold-start and shutdown
- [ ] **W185.15** [master:05.15] Certify editor+AI+agent E2E workflow

Exit: code+test+receipt all at same immutable source SHA, real native AMD/Windows evidence where required.

## Batch 186 / primary — Production release

- [ ] **W186.01** [master:06.01] Parse-check release verification scripts
- [ ] **W186.02** [master:06.02] Reject certification without source SHA
- [ ] **W186.03** [master:06.03] Verify receipt-to-source identity
- [ ] **W186.04** [master:06.04] Check artifact length, checksum and mutation
- [ ] **W186.05** [master:06.05] Preserve failed-job logs
- [ ] **W186.06** [master:06.06] Generate CTest JUnit artifacts
- [ ] **W186.07** [master:06.07] Build Win32 native Release cleanly
- [ ] **W186.08** [master:06.08] Build Linux reference closure targets
- [ ] **W186.09** [master:06.09] Detect unresolved symbols and no-op stubs
- [ ] **W186.10** [master:06.10] Build independently reproducible package
- [ ] **W186.11** [master:06.11] Inventory shipping binary dependencies
- [ ] **W186.12** [master:06.12] Capture dual-GPU hardware receipts
- [ ] **W186.13** [master:06.13] Perform clean-machine installer smoke
- [ ] **W186.14** [master:06.14] Freeze signed release manifest and hashes
- [ ] **W186.15** [master:06.15] Publish only after all mandatory gates PASS

Exit: code+test+receipt all at same immutable source SHA, real native AMD/Windows evidence where required.

## Batch 187 / primary — Architecture and quantization

- [ ] **W187.01** [master:31.04] Measure warm prefill TPS
- [ ] **W187.02** [master:30.04] Compile independent C++17 tests
- [ ] **W187.03** [master:29.04] Apply CLI precedence
- [ ] **W187.04** [master:28.04] Normalize UTF-8 input
- [ ] **W187.05** [master:27.04] Bound patch allocation
- [ ] **W187.06** [master:26.04] Select REAPSELF package
- [ ] **W187.07** [master:25.04] Implement CPU/device register abstraction
- [ ] **W187.08** [master:24.04] Preserve reconstruction metadata
- [ ] **W187.09** [master:23.04] Expose configuration surface
- [ ] **W187.10** [master:22.04] Reject stale screenshot
- [ ] **W187.11** [master:21.04] Expose DOM title
- [ ] **W187.12** [master:20.04] Write stdin reliably
- [ ] **W187.13** [master:19.04] Verify conditional breakpoint handling
- [ ] **W187.14** [master:18.04] Track per-agent conversation
- [ ] **W187.15** [master:17.04] Forward generation request

Exit: code+test+receipt all at same immutable source SHA, real native AMD/Windows evidence where required.

## Batch 188 / primary — Deep2 attention

- [ ] **W188.01** [master:16.04] Validate chat template selection
- [ ] **W188.02** [master:15.04] Identify GPT-OSS MoE
- [ ] **W188.03** [master:14.04] Handle Harmony and plain templates
- [ ] **W188.04** [master:13.04] Validate prefill-to-decode handoff
- [ ] **W188.05** [master:12.04] Validate MXFP4 decoding
- [ ] **W188.06** [master:11.04] Avoid duplicate tensor uploads
- [ ] **W188.07** [master:10.04] Verify initial range-code bytes
- [ ] **W188.08** [master:09.04] Implement safe expert GEMV dispatch
- [ ] **W188.09** [master:08.04] Verify convolution padding boundaries
- [ ] **W188.10** [master:07.04] Verify Q4_K block-wise dot products
- [ ] **W188.11** [master:31.05] Measure sustained decode TPS
- [ ] **W188.12** [master:30.05] Register complete CTest suite
- [ ] **W188.13** [master:29.05] Reject invalid GPU selection
- [ ] **W188.14** [master:28.05] Handle punctuation and pauses
- [ ] **W188.15** [master:27.05] Apply patch transactionally

Exit: code+test+receipt all at same immutable source SHA, real native AMD/Windows evidence where required.

## Batch 189 / primary — Vulkan memory and kernels

- [ ] **W189.01** [master:26.05] Select ROM image
- [ ] **W189.02** [master:25.05] Decode valid instructions
- [ ] **W189.03** [master:24.05] Validate physical offsets
- [ ] **W189.04** [master:23.05] Start and stop engine safely
- [ ] **W189.05** [master:22.05] Preserve monitor geometry
- [ ] **W189.06** [master:21.05] Expose DOM body
- [ ] **W189.07** [master:20.05] Capture stdout
- [ ] **W189.08** [master:19.05] Step over
- [ ] **W189.09** [master:18.05] Constrain tool recursion
- [ ] **W189.10** [master:17.05] Receive streaming SSE
- [ ] **W189.11** [master:16.05] Stream valid SSE events
- [ ] **W189.12** [master:15.05] Identify SSM/Mamba topology
- [ ] **W189.13** [master:14.05] Verify token-to-byte decode
- [ ] **W189.14** [master:13.05] Test per-token KV append
- [ ] **W189.15** [master:12.05] Verify norm operations

Exit: code+test+receipt all at same immutable source SHA, real native AMD/Windows evidence where required.

## Batch 190 / primary — SSM and MoE

- [ ] **W190.01** [master:11.05] Bind KV buffers to owning device
- [ ] **W190.02** [master:10.05] Verify cumulative model lookup
- [ ] **W190.03** [master:09.05] Verify routing permutation
- [ ] **W190.04** [master:08.05] Verify recurrent scan state
- [ ] **W190.05** [master:07.05] Validate Q6_K scales and zero points
- [ ] **W190.06** [master:31.06] Record RAM/VRAM peak
- [ ] **W190.07** [master:30.06] Retain JUnit and failure logs
- [ ] **W190.08** [master:29.06] Validate model paths
- [ ] **W190.09** [master:28.06] Stream synthesized samples
- [ ] **W190.10** [master:27.06] Rollback after read failure
- [ ] **W190.11** [master:26.06] Validate container metadata
- [ ] **W190.12** [master:25.06] Trap invalid instructions
- [ ] **W190.13** [master:24.06] Verify ROM manifest checksum
- [ ] **W190.14** [master:23.06] Validate capture/display pipeline
- [ ] **W190.15** [master:22.06] Calibrate DPI scaling

Exit: code+test+receipt all at same immutable source SHA, real native AMD/Windows evidence where required.

## Batch 191 / kicker — Multi-GPU and ownership

- [ ] **W191.01** [master:21.06] Implement limited JS bridge
- [ ] **W191.02** [master:20.06] Capture stderr
- [ ] **W191.03** [master:19.06] Step into
- [ ] **W191.04** [master:18.06] Capture stdout/stderr separately
- [ ] **W191.05** [master:17.06] Handle empty chunks
- [ ] **W191.06** [master:16.06] Handle cancellation/disconnect
- [ ] **W191.07** [master:15.06] Validate tensor-name mapping
- [ ] **W191.08** [master:14.06] Handle split UTF-8 sequences
- [ ] **W191.09** [master:13.06] Test attention over cached keys
- [ ] **W191.10** [master:12.06] Verify attention score and softmax
- [ ] **W191.11** [master:11.06] Synchronize cross-device transfers
- [ ] **W191.12** [master:10.06] Verify bitstream termination
- [ ] **W191.13** [master:09.06] Implement bounded dispatch batching
- [ ] **W191.14** [master:08.06] Handle state reset on new request
- [ ] **W191.15** [master:07.06] Compare Vulkan GEMV output to scalar CPU

Exit: code+test+receipt all at same immutable source SHA, real native AMD/Windows evidence where required.

## Batch 192 / kicker — Out-of-core and patch transactions

- [ ] **W192.01** [master:31.07] Record GPU submissions per token
- [ ] **W192.02** [master:30.07] Enumerate linked native symbols
- [ ] **W192.03** [master:29.07] Validate server endpoints
- [ ] **W192.04** [master:28.07] Cancel synthesis
- [ ] **W192.05** [master:27.07] Reconstruct immutable base
- [ ] **W192.06** [master:26.07] Validate tokenizer compatibility
- [ ] **W192.07** [master:25.07] Validate resource bounds
- [ ] **W192.08** [master:24.07] Reject corrupt ROM input
- [ ] **W192.09** [master:23.07] Validate input routing
- [ ] **W192.10** [master:22.07] Support multi-monitor coordinates
- [ ] **W192.11** [master:21.07] Prevent cross-origin leakage
- [ ] **W192.12** [master:20.07] Report exact exit code
- [ ] **W192.13** [master:19.07] Step out
- [ ] **W192.14** [master:18.07] Return exact process exit code
- [ ] **W192.15** [master:17.07] Handle malformed JSON chunks

Exit: code+test+receipt all at same immutable source SHA, real native AMD/Windows evidence where required.

## Batch 193 / kicker — REAPSELF entropy/decoder

- [ ] **W193.01** [master:16.07] Enforce concurrent request admission
- [ ] **W193.02** [master:15.07] Validate head count and GQA factors
- [ ] **W193.03** [master:14.07] Reject invalid continuation bytes
- [ ] **W193.04** [master:13.07] Test cache layout across GQA heads
- [ ] **W193.05** [master:12.07] Verify RoPE positions
- [ ] **W193.06** [master:11.07] Track command-buffer ownership
- [ ] **W193.07** [master:10.07] Validate GPU block offsets
- [ ] **W193.08** [master:09.07] Synchronize expert output reduction
- [ ] **W193.09** [master:08.07] Reject state dimension overflow
- [ ] **W193.10** [master:07.07] Bound shader dispatch dimensions
- [ ] **W193.11** [master:31.08] Measure cache hit ratio
- [ ] **W193.12** [master:30.08] Identify reachable no-op stubs
- [ ] **W193.13** [master:29.08] Migrate old configuration
- [ ] **W193.14** [master:28.08] Reject empty text
- [ ] **W193.15** [master:27.08] Avoid patch ordering drift

Exit: code+test+receipt all at same immutable source SHA, real native AMD/Windows evidence where required.

## Batch 194 / kicker — Agent and provider operations

- [ ] **W194.01** [master:26.08] Determine architecture
- [ ] **W194.02** [master:25.08] Test deterministic execution
- [ ] **W194.03** [master:24.08] Support stream-only ROM loader
- [ ] **W194.04** [master:23.08] Constrain network exposure
- [ ] **W194.05** [master:22.08] Connect actual vision model
- [ ] **W194.06** [master:21.08] Cancel navigation
- [ ] **W194.07** [master:20.08] Support Unicode output
- [ ] **W194.08** [master:19.08] Pause and continue
- [ ] **W194.09** [master:18.08] Apply tool-call timeout
- [ ] **W194.10** [master:17.08] Cancel in-flight request
- [ ] **W194.11** [master:16.08] Reject oversized payloads
- [ ] **W194.12** [master:15.08] Validate layer index bounds
- [ ] **W194.13** [master:14.08] Handle cancellation mid-codepoint
- [ ] **W194.14** [master:13.08] Handle cancellation cleanup
- [ ] **W194.15** [master:12.08] Verify MoE router and expert GEMV

Exit: code+test+receipt all at same immutable source SHA, real native AMD/Windows evidence where required.

## Batch 195 / kicker — Win32 launcher and profile

- [ ] **W195.01** [master:11.08] Test draft/target split
- [ ] **W195.02** [master:10.08] Reject truncated block transfer
- [ ] **W195.03** [master:09.08] Recover from injected device loss
- [ ] **W195.04** [master:08.08] Support chunked prefill
- [ ] **W195.05** [master:07.08] Reject zero-size dispatch
- [ ] **W195.06** [master:31.09] Measure reconstruction throughput
- [ ] **W195.07** [master:30.09] Replace production placeholders
- [ ] **W195.08** [master:29.09] Inventory Carmilla cipher algorithm
- [ ] **W195.09** [master:28.09] Handle lost output device
- [ ] **W195.10** [master:27.09] Invalidate CPU cache
- [ ] **W195.11** [master:26.09] Choose CPU/Vulkan backend
- [ ] **W195.12** [master:25.09] Expose step/run/pause API
- [ ] **W195.13** [master:24.09] Map ROM architecture
- [ ] **W195.14** [master:23.09] Authenticate sessions
- [ ] **W195.15** [master:22.09] Generate structured observation

Exit: code+test+receipt all at same immutable source SHA, real native AMD/Windows evidence where required.

## Batch 196 / kicker — DAP/terminal/browser integration

- [ ] **W196.01** [master:21.09] Handle offline mode
- [ ] **W196.02** [master:20.09] Cancel active command
- [ ] **W196.03** [master:19.09] Inspect stack frames
- [ ] **W196.04** [master:18.09] Cancel spawned commands
- [ ] **W196.05** [master:17.09] Reconnect after transport loss
- [ ] **W196.06** [master:16.09] Bound worker threads
- [ ] **W196.07** [master:15.09] Validate FFN dimensions
- [ ] **W196.08** [master:14.09] Apply EOS and stop sequences
- [ ] **W196.09** [master:13.09] Handle unload/reload cleanup
- [ ] **W196.10** [master:12.09] Verify SSM state updates
- [ ] **W196.11** [master:11.09] Test device-specific quarantine
- [ ] **W196.12** [master:10.09] Handle GPU decoder cancellation
- [ ] **W196.13** [master:09.09] Quarantine only failing GPU
- [ ] **W196.14** [master:08.09] Support token-by-token decode
- [ ] **W196.15** [master:07.09] Test 5632-to-32000 lm_head geometry

Exit: code+test+receipt all at same immutable source SHA, real native AMD/Windows evidence where required.

## Batch 197 / kicker — ScreenPilot Sunshine audio

- [ ] **W197.01** [master:31.10] Run R9700-only endurance
- [ ] **W197.02** [master:30.10] Exclude archived reference objects
- [ ] **W197.03** [master:29.10] Verify nonce uniqueness
- [ ] **W197.04** [master:28.10] Recover after TTS failure
- [ ] **W197.05** [master:27.10] Invalidate GPU residency
- [ ] **W197.06** [master:26.10] Request residency admission
- [ ] **W197.07** [master:25.10] Connect DAP debugger
- [ ] **W197.08** [master:24.10] Connect REAPSELF records
- [ ] **W197.09** [master:23.10] Handle reconnect
- [ ] **W197.10** [master:22.10] Plan bounded actions
- [ ] **W197.11** [master:21.10] Dispose navigation callbacks
- [ ] **W197.12** [master:20.10] Terminate orphan child
- [ ] **W197.13** [master:19.10] Inspect variables and threads
- [ ] **W197.14** [master:18.10] Prevent stale result reuse
- [ ] **W197.15** [master:17.10] Enforce timeout

Exit: code+test+receipt all at same immutable source SHA, real native AMD/Windows evidence where required.

## Batch 198 / kicker — Security and distribution

- [ ] **W198.01** [master:16.10] Provide model load/unload feedback
- [ ] **W198.02** [master:15.10] Reject unsupported metadata explicitly
- [ ] **W198.03** [master:14.10] Prevent duplicate streamed bytes
- [ ] **W198.04** [master:13.10] Verify truncated-context policy
- [ ] **W198.05** [master:12.10] Verify entropy decode reference
- [ ] **W198.06** [master:11.10] Rebalance after device loss
- [ ] **W198.07** [master:10.10] Compare all entropy blocks to CPU
- [ ] **W198.08** [master:09.10] Free stale command buffers
- [ ] **W198.09** [master:08.10] Synchronize SSM buffers with KV path
- [ ] **W198.10** [master:07.10] Isolate first divergent reduction op
- [ ] **W198.11** [master:31.11] Run RX7800XT-only endurance
- [ ] **W198.12** [master:30.11] Inventory runtime dependencies
- [ ] **W198.13** [master:29.11] Verify key lifecycle
- [ ] **W198.14** [master:28.11] Release audio buffers
- [ ] **W198.15** [master:27.11] Coordinate active requests

Exit: code+test+receipt all at same immutable source SHA, real native AMD/Windows evidence where required.

## Batch 199 / kicker — Sustained stress and performance

- [ ] **W199.01** [master:26.11] Report progress
- [ ] **W199.02** [master:25.11] Connect IDE view
- [ ] **W199.03** [master:24.11] Connect Deep2 runtime
- [ ] **W199.04** [master:23.11] Handle display resolution change
- [ ] **W199.05** [master:22.11] Validate mouse coordinates
- [ ] **W199.06** [master:21.11] Isolate browser sessions
- [ ] **W199.07** [master:20.11] Resize terminal viewport
- [ ] **W199.08** [master:19.11] Capture debugger stdout/stderr
- [ ] **W199.09** [master:18.11] Support workspace file operations
- [ ] **W199.10** [master:17.11] Prevent duplicate emitted tokens
- [ ] **W199.11** [master:16.11] Enforce authentication on exposed ports
- [ ] **W199.12** [master:15.11] Load known reference prompts
- [ ] **W199.13** [master:14.11] Verify server/client stream agreement
- [ ] **W199.14** [master:13.11] Verify dual-GPU KV owner
- [ ] **W199.15** [master:12.11] Verify tokenizer encode/decode

Exit: code+test+receipt all at same immutable source SHA, real native AMD/Windows evidence where required.

## Batch 200 / kicker — Independent product certification

- [ ] **W200.01** [master:11.11] Verify single-GPU fallback quality
- [ ] **W200.02** [master:10.11] Investigate historical 563/566 failures
- [ ] **W200.03** [master:09.11] Recompute state after fallback
- [ ] **W200.04** [master:08.11] Compare CPU and GPU SSM outputs
- [ ] **W200.05** [master:07.11] Validate accumulator precision
- [ ] **W200.06** [master:31.12] Run dual-GPU endurance
- [ ] **W200.07** [master:30.12] Build portable artifact
- [ ] **W200.08** [master:29.12] Reject tampered encrypted package
- [ ] **W200.09** [master:28.12] Expose IDE UI control
- [ ] **W200.10** [master:27.12] Reject stale model identity
- [ ] **W200.11** [master:26.12] Support cancellation
- [ ] **W200.12** [master:25.12] Integrate ROM model loader
- [ ] **W200.13** [master:24.12] Support format migration
- [ ] **W200.14** [master:23.12] Handle encoder failure
- [ ] **W200.15** [master:22.12] Validate keyboard action policy

Exit: code+test+receipt all at same immutable source SHA, real native AMD/Windows evidence where required.

## Full subsystem and non-subsystem finish line

This wave does not waive any part of the 36-subsystem/backend definition of done or the BEA-01–BEA-48 Beaconism contract. All claimed product surfaces must pass: REAP/REAPSELF and codecs/entropy, original architecture/ROM/emulator, GGUF/tokenizer, Deep2 CPU/Vulkan/quantized attention/GQA/MLA/KV/SSM/MoE, Elastic and Beaconism/out-of-core, dual AMD hardware, original Win32 launcher, editor/LSP/Git/DAP/terminal/browser, agents/Colibri/Ollama/MCP, ScreenPilot/Sunshine/audio, security/native MASM/build, CI and installer, performance and release.

Current blockers include Deep2 concurrent-PR reconciliation and numerical parity; GUI proof for the original launcher; GPU entropy, SSM/MoE and package-only semantic coherence; all 48 Beaconism gates; Win32 editor+AI+debug E2E and clean-machine installer. All items remain unchecked.
