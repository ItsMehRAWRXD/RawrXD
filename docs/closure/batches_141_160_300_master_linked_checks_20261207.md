# Wave 18: batches 141–160, 10 primary + 10 kicker × 15 acceptance checks

This is a **300-check rotation over the canonical 465 unique requirements**, not 300 new missing features nor 300 completed implementations. First 90 targets are the six principal ledgers; remaining 210 are the previously defined master entries selected by rotation. Nothing is marked complete. `PROMOTE=0`.

## Initial 3/15 targets per principal ledger

| Ledger | Source-authoritative first three |
|---|---|
| REAPSELF | W141.01 → 01.01 Prove package-only reconstruction with original GGUF absent; W141.02 → 01.02 Confirm RAW and ZERO codec byte parity; W141.03 → 01.03 Confirm CONSTANT and REPEAT codec byte parity |
| Deep2 | W142.01 → 02.01 Capture CPU reference prefill logits; W142.02 → 02.02 Capture native prefill logits; W142.03 → 02.03 Report first-divergent token/op |
| Beaconism | W143.01 → 03.01 Enforce generation-qualified admission/release; W143.02 → 03.02 Reject stale/double lease release; W143.03 → 03.03 Coalesce same-tensor concurrent acquisitions |
| Original architecture | W144.01 → 04.01 Use actual immutable file-backed tensor bytes; W144.02 → 04.02 Enforce transactional patch publication; W144.03 → 04.03 Reconstruct base before patch reapply |
| Expanded IDE | W145.01 → 05.01 Preserve dirty-state across failed save; W145.02 → 05.02 Restore active tab selection on load failure; W145.03 → 05.03 Validate all tab identity boundaries |
| Production release | W146.01 → 06.01 Parse-check release verification scripts; W146.02 → 06.02 Reject certification without source SHA; W146.03 → 06.03 Verify receipt-to-source identity |

## Completion evidence contract

Acceptance requires exact source SHA, actual changed production code where needed, CTest/GUI/hardware receipt as appropriate, artifact SHA and no fallback masking. The original description and ID are reproduced below and must be compared with the canonical master by CI. A committed document is not production completion.

## Batch 141 / primary — REAPSELF

- [ ] **W141.01** [master:01.01] Prove package-only reconstruction with original GGUF absent
- [ ] **W141.02** [master:01.02] Confirm RAW and ZERO codec byte parity
- [ ] **W141.03** [master:01.03] Confirm CONSTANT and REPEAT codec byte parity
- [ ] **W141.04** [master:01.04] Confirm DICTIONARY reference bounds
- [ ] **W141.05** [master:01.05] Confirm BITPACK and DELTA parity
- [ ] **W141.06** [master:01.06] Confirm RLE and LZ parity
- [ ] **W141.07** [master:01.07] Prove range-entropy decoder exactness
- [ ] **W141.08** [master:01.08] Verify GPU Fenwick decoder against CPU on every record
- [ ] **W141.09** [master:01.09] Reject corrupt record before output publication
- [ ] **W141.10** [master:01.10] Bound transient scratch workspace
- [ ] **W141.11** [master:01.11] Enforce host-only Beaconism admission in memoryless mode
- [ ] **W141.12** [master:01.12] Release generation-qualified reservations on every exit
- [ ] **W141.13** [master:01.13] Verify package identity and L2 checksums
- [ ] **W141.14** [master:01.14] Connect device-resident reconstruction to consumers
- [ ] **W141.15** [master:01.15] Produce reproducible standalone REAPSELF certificate

**Gate:** source code and native test passing on the same immutable commit, and Win32/AMD evidence when applicable.

## Batch 142 / primary — Deep2

- [ ] **W142.01** [master:02.01] Capture CPU reference prefill logits
- [ ] **W142.02** [master:02.02] Capture native prefill logits
- [ ] **W142.03** [master:02.03] Report first-divergent token/op
- [ ] **W142.04** [master:02.04] Verify Q4_K lm_head GEMV parity
- [ ] **W142.05** [master:02.05] Verify Q6_K dequant/GEMV parity
- [ ] **W142.06** [master:02.06] Verify MXFP4 router/expert parity
- [ ] **W142.07** [master:02.07] Complete SSM causal convolution
- [ ] **W142.08** [master:02.08] Complete SSM recurrent update
- [ ] **W142.09** [master:02.09] Complete gated attention parity
- [ ] **W142.10** [master:02.10] Enable safe native Vulkan MoE routing
- [ ] **W142.11** [master:02.11] Prove persistent KV read/write ownership
- [ ] **W142.12** [master:02.12] Verify multistep prefill-to-decode parity
- [ ] **W142.13** [master:02.13] Sustain dual-GPU decoding without fallback
- [ ] **W142.14** [master:02.14] Measure decode TPS and memory at fixed SHA
- [ ] **W142.15** [master:02.15] Issue R19/R20 native runtime acceptance receipts

**Gate:** source code and native test passing on the same immutable commit, and Win32/AMD evidence when applicable.

## Batch 143 / primary — Beaconism

- [ ] **W143.01** [master:03.01] Enforce generation-qualified admission/release
- [ ] **W143.02** [master:03.02] Reject stale/double lease release
- [ ] **W143.03** [master:03.03] Coalesce same-tensor concurrent acquisitions
- [ ] **W143.04** [master:03.04] Preserve pinned residency through eviction
- [ ] **W143.05** [master:03.05] Bound prefetch queue and cancellation
- [ ] **W143.06** [master:03.06] Drain shutdown futures before destruction
- [ ] **W143.07** [master:03.07] Verify reentrant observer callbacks
- [ ] **W143.08** [master:03.08] Account RAM alignment and mapped bytes
- [ ] **W143.09** [master:03.09] Account external GPU reservations
- [ ] **W143.10** [master:03.10] Reject device-unsafe placement after quarantine
- [ ] **W143.11** [master:03.11] Recover only drained device generations
- [ ] **W143.12** [master:03.12] Track cross-GPU ownership and transfers
- [ ] **W143.13** [master:03.13] Prove no memoryless host-to-GPU spill
- [ ] **W143.14** [master:03.14] Stress concurrent session acquire/release
- [ ] **W143.15** [master:03.15] Certify live R9700/RX7800XT memory bounds

**Gate:** source code and native test passing on the same immutable commit, and Win32/AMD evidence when applicable.

## Batch 144 / primary — Original architecture

- [ ] **W144.01** [master:04.01] Use actual immutable file-backed tensor bytes
- [ ] **W144.02** [master:04.02] Enforce transactional patch publication
- [ ] **W144.03** [master:04.03] Reconstruct base before patch reapply
- [ ] **W144.04** [master:04.04] Check patch toggle and removal rollback
- [ ] **W144.05** [master:04.05] Bound base-plus-patch-plus-staging memory
- [ ] **W144.06** [master:04.06] Resolve real native backend entrypoints
- [ ] **W144.07** [master:04.07] Exclude archived linker stubs
- [ ] **W144.08** [master:04.08] Validate model architecture metadata
- [ ] **W144.09** [master:04.09] Connect canonical REAP ROM loader
- [ ] **W144.10** [master:04.10] Connect native emulator execution
- [ ] **W144.11** [master:04.11] Verify MASM symbol ownership
- [ ] **W144.12** [master:04.12] Connect GPU tensor consumption
- [ ] **W144.13** [master:04.13] Verify CPU/GPU architecture parity
- [ ] **W144.14** [master:04.14] Test source-independent runtime reload
- [ ] **W144.15** [master:04.15] Produce original architecture runtime certificate

**Gate:** source code and native test passing on the same immutable commit, and Win32/AMD evidence when applicable.

## Batch 145 / primary — Expanded IDE

- [ ] **W145.01** [master:05.01] Preserve dirty-state across failed save
- [ ] **W145.02** [master:05.02] Restore active tab selection on load failure
- [ ] **W145.03** [master:05.03] Validate all tab identity boundaries
- [ ] **W145.04** [master:05.04] Recover UTF-8 and unsaved document sessions
- [ ] **W145.05** [master:05.05] Test canonical GUI launcher from clean checkout
- [ ] **W145.06** [master:05.06] Run Win32 terminal lifecycle smoke
- [ ] **W145.07** [master:05.07] Run DAP launch/step/stop smoke
- [ ] **W145.08** [master:05.08] Verify browser HTTPS and DOM
- [ ] **W145.09** [master:05.09] Verify workspace indexing and file search
- [ ] **W145.10** [master:05.10] Verify model selector and backend discovery
- [ ] **W145.11** [master:05.11] Verify agent tool permissions and cancellation
- [ ] **W145.12** [master:05.12] Connect Sunshine lifecycle to IDE
- [ ] **W145.13** [master:05.13] Connect ScreenPilot vision inference
- [ ] **W145.14** [master:05.14] Run repeated IDE cold-start and shutdown
- [ ] **W145.15** [master:05.15] Certify editor+AI+agent E2E workflow

**Gate:** source code and native test passing on the same immutable commit, and Win32/AMD evidence when applicable.

## Batch 146 / primary — Production release

- [ ] **W146.01** [master:06.01] Parse-check release verification scripts
- [ ] **W146.02** [master:06.02] Reject certification without source SHA
- [ ] **W146.03** [master:06.03] Verify receipt-to-source identity
- [ ] **W146.04** [master:06.04] Check artifact length, checksum and mutation
- [ ] **W146.05** [master:06.05] Preserve failed-job logs
- [ ] **W146.06** [master:06.06] Generate CTest JUnit artifacts
- [ ] **W146.07** [master:06.07] Build Win32 native Release cleanly
- [ ] **W146.08** [master:06.08] Build Linux reference closure targets
- [ ] **W146.09** [master:06.09] Detect unresolved symbols and no-op stubs
- [ ] **W146.10** [master:06.10] Build independently reproducible package
- [ ] **W146.11** [master:06.11] Inventory shipping binary dependencies
- [ ] **W146.12** [master:06.12] Capture dual-GPU hardware receipts
- [ ] **W146.13** [master:06.13] Perform clean-machine installer smoke
- [ ] **W146.14** [master:06.14] Freeze signed release manifest and hashes
- [ ] **W146.15** [master:06.15] Publish only after all mandatory gates PASS

**Gate:** source code and native test passing on the same immutable commit, and Win32/AMD evidence when applicable.

## Batch 147 / primary — Vulkan kernels

- [ ] **W147.01** [master:27.02] Validate patch type
- [ ] **W147.02** [master:28.02] Enumerate installed voices
- [ ] **W147.03** [master:29.02] Load persisted settings
- [ ] **W147.04** [master:30.02] Deduplicate redundant CI triggers
- [ ] **W147.05** [master:31.02] Record REAPSELF package loading time
- [ ] **W147.06** [master:07.03] Validate Q4_K packed block geometry
- [ ] **W147.07** [master:08.03] Implement depthwise causal conv1d
- [ ] **W147.08** [master:09.03] Verify expert weight quantization
- [ ] **W147.09** [master:10.03] Match Fenwick rescale threshold
- [ ] **W147.10** [master:11.03] Enforce per-device residency limits
- [ ] **W147.11** [master:12.03] Validate Q6_K unpacking
- [ ] **W147.12** [master:13.03] Isolate concurrent session KV
- [ ] **W147.13** [master:14.03] Preserve architecture special tokens
- [ ] **W147.14** [master:15.03] Identify Nemotron hybrid blocks
- [ ] **W147.15** [master:16.03] Validate completion request JSON

**Gate:** source code and native test passing on the same immutable commit, and Win32/AMD evidence when applicable.

## Batch 148 / primary — Quantization

- [ ] **W148.01** [master:17.03] Select provider model
- [ ] **W148.02** [master:18.03] Bind authorized model endpoint
- [ ] **W148.03** [master:19.03] Set and clear breakpoints
- [ ] **W148.04** [master:20.03] Inject environment block
- [ ] **W148.05** [master:21.03] Navigate forward/back
- [ ] **W148.06** [master:22.03] Enforce user action permissions
- [ ] **W148.07** [master:23.03] Link native IDE command
- [ ] **W148.08** [master:24.03] Enumerate stored tensors
- [ ] **W148.09** [master:25.03] Implement memory address model
- [ ] **W148.10** [master:26.03] Select REAP package
- [ ] **W148.11** [master:27.03] Validate patch range
- [ ] **W148.12** [master:28.03] Select requested voice
- [ ] **W148.13** [master:29.03] Apply environment overrides
- [ ] **W148.14** [master:30.03] Compile clean Win32 Release
- [ ] **W148.15** [master:31.03] Measure cold prefill TPS

**Gate:** source code and native test passing on the same immutable commit, and Win32/AMD evidence when applicable.

## Batch 149 / primary — Attention and KV

- [ ] **W149.01** [master:07.04] Verify Q4_K block-wise dot products
- [ ] **W149.02** [master:08.04] Verify convolution padding boundaries
- [ ] **W149.03** [master:09.04] Implement safe expert GEMV dispatch
- [ ] **W149.04** [master:10.04] Verify initial range-code bytes
- [ ] **W149.05** [master:11.04] Avoid duplicate tensor uploads
- [ ] **W149.06** [master:12.04] Validate MXFP4 decoding
- [ ] **W149.07** [master:13.04] Validate prefill-to-decode handoff
- [ ] **W149.08** [master:14.04] Handle Harmony and plain templates
- [ ] **W149.09** [master:15.04] Identify GPT-OSS MoE
- [ ] **W149.10** [master:16.04] Validate chat template selection
- [ ] **W149.11** [master:17.04] Forward generation request
- [ ] **W149.12** [master:18.04] Track per-agent conversation
- [ ] **W149.13** [master:19.04] Verify conditional breakpoint handling
- [ ] **W149.14** [master:20.04] Write stdin reliably
- [ ] **W149.15** [master:21.04] Expose DOM title

**Gate:** source code and native test passing on the same immutable commit, and Win32/AMD evidence when applicable.

## Batch 150 / primary — SSM/Mamba

- [ ] **W150.01** [master:22.04] Reject stale screenshot
- [ ] **W150.02** [master:23.04] Expose configuration surface
- [ ] **W150.03** [master:24.04] Preserve reconstruction metadata
- [ ] **W150.04** [master:25.04] Implement CPU/device register abstraction
- [ ] **W150.05** [master:26.04] Select REAPSELF package
- [ ] **W150.06** [master:27.04] Bound patch allocation
- [ ] **W150.07** [master:28.04] Normalize UTF-8 input
- [ ] **W150.08** [master:29.04] Apply CLI precedence
- [ ] **W150.09** [master:30.04] Compile independent C++17 tests
- [ ] **W150.10** [master:31.04] Measure warm prefill TPS
- [ ] **W150.11** [master:07.05] Validate Q6_K scales and zero points
- [ ] **W150.12** [master:08.05] Verify recurrent scan state
- [ ] **W150.13** [master:09.05] Verify routing permutation
- [ ] **W150.14** [master:10.05] Verify cumulative model lookup
- [ ] **W150.15** [master:11.05] Bind KV buffers to owning device

**Gate:** source code and native test passing on the same immutable commit, and Win32/AMD evidence when applicable.

## Batch 151 / kicker — MoE routing

- [ ] **W151.01** [master:12.05] Verify norm operations
- [ ] **W151.02** [master:13.05] Test per-token KV append
- [ ] **W151.03** [master:14.05] Verify token-to-byte decode
- [ ] **W151.04** [master:15.05] Identify SSM/Mamba topology
- [ ] **W151.05** [master:16.05] Stream valid SSE events
- [ ] **W151.06** [master:17.05] Receive streaming SSE
- [ ] **W151.07** [master:18.05] Constrain tool recursion
- [ ] **W151.08** [master:19.05] Step over
- [ ] **W151.09** [master:20.05] Capture stdout
- [ ] **W151.10** [master:21.05] Expose DOM body
- [ ] **W151.11** [master:22.05] Preserve monitor geometry
- [ ] **W151.12** [master:23.05] Start and stop engine safely
- [ ] **W151.13** [master:24.05] Validate physical offsets
- [ ] **W151.14** [master:25.05] Decode valid instructions
- [ ] **W151.15** [master:26.05] Select ROM image

**Gate:** source code and native test passing on the same immutable commit, and Win32/AMD evidence when applicable.

## Batch 152 / kicker — Dual AMD GPUs

- [ ] **W152.01** [master:27.05] Apply patch transactionally
- [ ] **W152.02** [master:28.05] Handle punctuation and pauses
- [ ] **W152.03** [master:29.05] Reject invalid GPU selection
- [ ] **W152.04** [master:30.05] Register complete CTest suite
- [ ] **W152.05** [master:31.05] Measure sustained decode TPS
- [ ] **W152.06** [master:07.06] Compare Vulkan GEMV output to scalar CPU
- [ ] **W152.07** [master:08.06] Handle state reset on new request
- [ ] **W152.08** [master:09.06] Implement bounded dispatch batching
- [ ] **W152.09** [master:10.06] Verify bitstream termination
- [ ] **W152.10** [master:11.06] Synchronize cross-device transfers
- [ ] **W152.11** [master:12.06] Verify attention score and softmax
- [ ] **W152.12** [master:13.06] Test attention over cached keys
- [ ] **W152.13** [master:14.06] Handle split UTF-8 sequences
- [ ] **W152.14** [master:15.06] Validate tensor-name mapping
- [ ] **W152.15** [master:16.06] Handle cancellation/disconnect

**Gate:** source code and native test passing on the same immutable commit, and Win32/AMD evidence when applicable.

## Batch 153 / kicker — Memoryless residency

- [ ] **W153.01** [master:17.06] Handle empty chunks
- [ ] **W153.02** [master:18.06] Capture stdout/stderr separately
- [ ] **W153.03** [master:19.06] Step into
- [ ] **W153.04** [master:20.06] Capture stderr
- [ ] **W153.05** [master:21.06] Implement limited JS bridge
- [ ] **W153.06** [master:22.06] Calibrate DPI scaling
- [ ] **W153.07** [master:23.06] Validate capture/display pipeline
- [ ] **W153.08** [master:24.06] Verify ROM manifest checksum
- [ ] **W153.09** [master:25.06] Trap invalid instructions
- [ ] **W153.10** [master:26.06] Validate container metadata
- [ ] **W153.11** [master:27.06] Rollback after read failure
- [ ] **W153.12** [master:28.06] Stream synthesized samples
- [ ] **W153.13** [master:29.06] Validate model paths
- [ ] **W153.14** [master:30.06] Retain JUnit and failure logs
- [ ] **W153.15** [master:31.06] Record RAM/VRAM peak

**Gate:** source code and native test passing on the same immutable commit, and Win32/AMD evidence when applicable.

## Batch 154 / kicker — ROM and emulator

- [ ] **W154.01** [master:07.07] Bound shader dispatch dimensions
- [ ] **W154.02** [master:08.07] Reject state dimension overflow
- [ ] **W154.03** [master:09.07] Synchronize expert output reduction
- [ ] **W154.04** [master:10.07] Validate GPU block offsets
- [ ] **W154.05** [master:11.07] Track command-buffer ownership
- [ ] **W154.06** [master:12.07] Verify RoPE positions
- [ ] **W154.07** [master:13.07] Test cache layout across GQA heads
- [ ] **W154.08** [master:14.07] Reject invalid continuation bytes
- [ ] **W154.09** [master:15.07] Validate head count and GQA factors
- [ ] **W154.10** [master:16.07] Enforce concurrent request admission
- [ ] **W154.11** [master:17.07] Handle malformed JSON chunks
- [ ] **W154.12** [master:18.07] Return exact process exit code
- [ ] **W154.13** [master:19.07] Step out
- [ ] **W154.14** [master:20.07] Report exact exit code
- [ ] **W154.15** [master:21.07] Prevent cross-origin leakage

**Gate:** source code and native test passing on the same immutable commit, and Win32/AMD evidence when applicable.

## Batch 155 / kicker — Agent backends

- [ ] **W155.01** [master:22.07] Support multi-monitor coordinates
- [ ] **W155.02** [master:23.07] Validate input routing
- [ ] **W155.03** [master:24.07] Reject corrupt ROM input
- [ ] **W155.04** [master:25.07] Validate resource bounds
- [ ] **W155.05** [master:26.07] Validate tokenizer compatibility
- [ ] **W155.06** [master:27.07] Reconstruct immutable base
- [ ] **W155.07** [master:28.07] Cancel synthesis
- [ ] **W155.08** [master:29.07] Validate server endpoints
- [ ] **W155.09** [master:30.07] Enumerate linked native symbols
- [ ] **W155.10** [master:31.07] Record GPU submissions per token
- [ ] **W155.11** [master:07.08] Reject zero-size dispatch
- [ ] **W155.12** [master:08.08] Support chunked prefill
- [ ] **W155.13** [master:09.08] Recover from injected device loss
- [ ] **W155.14** [master:10.08] Reject truncated block transfer
- [ ] **W155.15** [master:11.08] Test draft/target split

**Gate:** source code and native test passing on the same immutable commit, and Win32/AMD evidence when applicable.

## Batch 156 / kicker — Developer tooling

- [ ] **W156.01** [master:12.08] Verify MoE router and expert GEMV
- [ ] **W156.02** [master:13.08] Handle cancellation cleanup
- [ ] **W156.03** [master:14.08] Handle cancellation mid-codepoint
- [ ] **W156.04** [master:15.08] Validate layer index bounds
- [ ] **W156.05** [master:16.08] Reject oversized payloads
- [ ] **W156.06** [master:17.08] Cancel in-flight request
- [ ] **W156.07** [master:18.08] Apply tool-call timeout
- [ ] **W156.08** [master:19.08] Pause and continue
- [ ] **W156.09** [master:20.08] Support Unicode output
- [ ] **W156.10** [master:21.08] Cancel navigation
- [ ] **W156.11** [master:22.08] Connect actual vision model
- [ ] **W156.12** [master:23.08] Constrain network exposure
- [ ] **W156.13** [master:24.08] Support stream-only ROM loader
- [ ] **W156.14** [master:25.08] Test deterministic execution
- [ ] **W156.15** [master:26.08] Determine architecture

**Gate:** source code and native test passing on the same immutable commit, and Win32/AMD evidence when applicable.

## Batch 157 / kicker — ScreenPilot Sunshine

- [ ] **W157.01** [master:27.08] Avoid patch ordering drift
- [ ] **W157.02** [master:28.08] Reject empty text
- [ ] **W157.03** [master:29.08] Migrate old configuration
- [ ] **W157.04** [master:30.08] Identify reachable no-op stubs
- [ ] **W157.05** [master:31.08] Measure cache hit ratio
- [ ] **W157.06** [master:07.09] Test 5632-to-32000 lm_head geometry
- [ ] **W157.07** [master:08.09] Support token-by-token decode
- [ ] **W157.08** [master:09.09] Quarantine only failing GPU
- [ ] **W157.09** [master:10.09] Handle GPU decoder cancellation
- [ ] **W157.10** [master:11.09] Test device-specific quarantine
- [ ] **W157.11** [master:12.09] Verify SSM state updates
- [ ] **W157.12** [master:13.09] Handle unload/reload cleanup
- [ ] **W157.13** [master:14.09] Apply EOS and stop sequences
- [ ] **W157.14** [master:15.09] Validate FFN dimensions
- [ ] **W157.15** [master:16.09] Bound worker threads

**Gate:** source code and native test passing on the same immutable commit, and Win32/AMD evidence when applicable.

## Batch 158 / kicker — Security release

- [ ] **W158.01** [master:17.09] Reconnect after transport loss
- [ ] **W158.02** [master:18.09] Cancel spawned commands
- [ ] **W158.03** [master:19.09] Inspect stack frames
- [ ] **W158.04** [master:20.09] Cancel active command
- [ ] **W158.05** [master:21.09] Handle offline mode
- [ ] **W158.06** [master:22.09] Generate structured observation
- [ ] **W158.07** [master:23.09] Authenticate sessions
- [ ] **W158.08** [master:24.09] Map ROM architecture
- [ ] **W158.09** [master:25.09] Expose step/run/pause API
- [ ] **W158.10** [master:26.09] Choose CPU/Vulkan backend
- [ ] **W158.11** [master:27.09] Invalidate CPU cache
- [ ] **W158.12** [master:28.09] Handle lost output device
- [ ] **W158.13** [master:29.09] Inventory Carmilla cipher algorithm
- [ ] **W158.14** [master:30.09] Replace production placeholders
- [ ] **W158.15** [master:31.09] Measure reconstruction throughput

**Gate:** source code and native test passing on the same immutable commit, and Win32/AMD evidence when applicable.

## Batch 159 / kicker — Soak and perf

- [ ] **W159.01** [master:07.10] Isolate first divergent reduction op
- [ ] **W159.02** [master:08.10] Synchronize SSM buffers with KV path
- [ ] **W159.03** [master:09.10] Free stale command buffers
- [ ] **W159.04** [master:10.10] Compare all entropy blocks to CPU
- [ ] **W159.05** [master:11.10] Rebalance after device loss
- [ ] **W159.06** [master:12.10] Verify entropy decode reference
- [ ] **W159.07** [master:13.10] Verify truncated-context policy
- [ ] **W159.08** [master:14.10] Prevent duplicate streamed bytes
- [ ] **W159.09** [master:15.10] Reject unsupported metadata explicitly
- [ ] **W159.10** [master:16.10] Provide model load/unload feedback
- [ ] **W159.11** [master:17.10] Enforce timeout
- [ ] **W159.12** [master:18.10] Prevent stale result reuse
- [ ] **W159.13** [master:19.10] Inspect variables and threads
- [ ] **W159.14** [master:20.10] Terminate orphan child
- [ ] **W159.15** [master:21.10] Dispose navigation callbacks

**Gate:** source code and native test passing on the same immutable commit, and Win32/AMD evidence when applicable.

## Batch 160 / kicker — Release certification

- [ ] **W160.01** [master:22.10] Plan bounded actions
- [ ] **W160.02** [master:23.10] Handle reconnect
- [ ] **W160.03** [master:24.10] Connect REAPSELF records
- [ ] **W160.04** [master:25.10] Connect DAP debugger
- [ ] **W160.05** [master:26.10] Request residency admission
- [ ] **W160.06** [master:27.10] Invalidate GPU residency
- [ ] **W160.07** [master:28.10] Recover after TTS failure
- [ ] **W160.08** [master:29.10] Verify nonce uniqueness
- [ ] **W160.09** [master:30.10] Exclude archived reference objects
- [ ] **W160.10** [master:31.10] Run R9700-only endurance
- [ ] **W160.11** [master:07.11] Validate accumulator precision
- [ ] **W160.12** [master:08.11] Compare CPU and GPU SSM outputs
- [ ] **W160.13** [master:09.11] Recompute state after fallback
- [ ] **W160.14** [master:10.11] Investigate historical 563/566 failures
- [ ] **W160.15** [master:11.11] Verify single-GPU fallback quality

**Gate:** source code and native test passing on the same immutable commit, and Win32/AMD evidence when applicable.

## Full IDE definition of done

The 465-target master and 36-system exit document remain authoritative for REAP, REAPSELF, entropy, GGUF/shards, Deep2 CPU/Vulkan, SSM, MoE, GQA/MLA/KV, Beaconism/Elastic, out-of-core, dual AMD, original architecture/ROM/emulator, Win32 launcher/editor/LSP/DAP/terminal/browser, agentic/Colibri/Ollama/MCP, ScreenPilot/Sunshine, audio, security/MASM/linker, CI, installer and reproducible release. The separate 48 Beaconism gates remain mandatory.

Deep2 concurrent branch reconciliation and numerical parity, original launcher real GUI execution, entropy and native SSM/MoE, memory budgets/leases, clean installer, product E2E and source-bound acceptance remain unverified blockers.
