# RawrXD — Wave 16, batches 101–120: 300 master-linked acceptance actions

> **Execution rotation, not 300 newly invented feature gaps.** Every entry maps to a distinct, exact-description target from canonical `31_batch_465_target_ledger_20261207.md`. This wave covers 300/465 unique master requirements, leaving 165 still in scope. Checked status is never inherited. No inference/GUI/hardware certification is claimed. `PROMOTE=0`.

## Six-ledger 3/15 starting milestones

| Ledger | First three canonical requirements |
|---|---|
| REAPSELF / source and codec | W101.01 ↔ 01.01: Prove package-only reconstruction with original GGUF absent; W101.02 ↔ 01.02: Confirm RAW and ZERO codec byte parity; W101.03 ↔ 01.03: Confirm CONSTANT and REPEAT codec byte parity |
| Deep2 / native parity | W102.01 ↔ 02.01: Capture CPU reference prefill logits; W102.02 ↔ 02.02: Capture native prefill logits; W102.03 ↔ 02.03: Report first-divergent token/op |
| Beaconism / lifetime and budgets | W103.01 ↔ 03.01: Enforce generation-qualified admission/release; W103.02 ↔ 03.02: Reject stale/double lease release; W103.03 ↔ 03.03: Coalesce same-tensor concurrent acquisitions |
| Original architecture / real runtime | W104.01 ↔ 04.01: Use actual immutable file-backed tensor bytes; W104.02 ↔ 04.02: Enforce transactional patch publication; W104.03 ↔ 04.03: Reconstruct base before patch reapply |
| Expanded IDE / editor and GUI | W105.01 ↔ 05.01: Preserve dirty-state across failed save; W105.02 ↔ 05.02: Restore active tab selection on load failure; W105.03 ↔ 05.03: Validate all tab identity boundaries |
| Production release / honest evidence | W106.01 ↔ 06.01: Parse-check release verification scripts; W106.02 ↔ 06.02: Reject certification without source SHA; W106.03 ↔ 06.03: Verify receipt-to-source identity |

## Evidence contract

All 300 checkboxes begin unchecked. A completed item requires its exact source commit SHA, executable/model hashes as applicable, named test, raw log receipt, and relevant Win32/AMD physical run. A doc, mock test, or draft PR is not certification. Fail CI if IDs are duplicated, source descriptions drift, or checkbox claims advance without independent proof.

## Batch 101 / primary — REAPSELF / source and codec

- [ ] **W101.01** [master:01.01] Prove package-only reconstruction with original GGUF absent
- [ ] **W101.02** [master:01.02] Confirm RAW and ZERO codec byte parity
- [ ] **W101.03** [master:01.03] Confirm CONSTANT and REPEAT codec byte parity
- [ ] **W101.04** [master:01.04] Confirm DICTIONARY reference bounds
- [ ] **W101.05** [master:01.05] Confirm BITPACK and DELTA parity
- [ ] **W101.06** [master:01.06] Confirm RLE and LZ parity
- [ ] **W101.07** [master:01.07] Prove range-entropy decoder exactness
- [ ] **W101.08** [master:01.08] Verify GPU Fenwick decoder against CPU on every record
- [ ] **W101.09** [master:01.09] Reject corrupt record before output publication
- [ ] **W101.10** [master:01.10] Bound transient scratch workspace
- [ ] **W101.11** [master:01.11] Enforce host-only Beaconism admission in memoryless mode
- [ ] **W101.12** [master:01.12] Release generation-qualified reservations on every exit
- [ ] **W101.13** [master:01.13] Verify package identity and L2 checksums
- [ ] **W101.14** [master:01.14] Connect device-resident reconstruction to consumers
- [ ] **W101.15** [master:01.15] Produce reproducible standalone REAPSELF certificate

**Acceptance:** test authoritative runtime source at exact SHA; provide native/GPU/product evidence if relevant; no checkbox-only PASS.

## Batch 102 / primary — Deep2 / native parity

- [ ] **W102.01** [master:02.01] Capture CPU reference prefill logits
- [ ] **W102.02** [master:02.02] Capture native prefill logits
- [ ] **W102.03** [master:02.03] Report first-divergent token/op
- [ ] **W102.04** [master:02.04] Verify Q4_K lm_head GEMV parity
- [ ] **W102.05** [master:02.05] Verify Q6_K dequant/GEMV parity
- [ ] **W102.06** [master:02.06] Verify MXFP4 router/expert parity
- [ ] **W102.07** [master:02.07] Complete SSM causal convolution
- [ ] **W102.08** [master:02.08] Complete SSM recurrent update
- [ ] **W102.09** [master:02.09] Complete gated attention parity
- [ ] **W102.10** [master:02.10] Enable safe native Vulkan MoE routing
- [ ] **W102.11** [master:02.11] Prove persistent KV read/write ownership
- [ ] **W102.12** [master:02.12] Verify multistep prefill-to-decode parity
- [ ] **W102.13** [master:02.13] Sustain dual-GPU decoding without fallback
- [ ] **W102.14** [master:02.14] Measure decode TPS and memory at fixed SHA
- [ ] **W102.15** [master:02.15] Issue R19/R20 native runtime acceptance receipts

**Acceptance:** test authoritative runtime source at exact SHA; provide native/GPU/product evidence if relevant; no checkbox-only PASS.

## Batch 103 / primary — Beaconism / lifetime and budgets

- [ ] **W103.01** [master:03.01] Enforce generation-qualified admission/release
- [ ] **W103.02** [master:03.02] Reject stale/double lease release
- [ ] **W103.03** [master:03.03] Coalesce same-tensor concurrent acquisitions
- [ ] **W103.04** [master:03.04] Preserve pinned residency through eviction
- [ ] **W103.05** [master:03.05] Bound prefetch queue and cancellation
- [ ] **W103.06** [master:03.06] Drain shutdown futures before destruction
- [ ] **W103.07** [master:03.07] Verify reentrant observer callbacks
- [ ] **W103.08** [master:03.08] Account RAM alignment and mapped bytes
- [ ] **W103.09** [master:03.09] Account external GPU reservations
- [ ] **W103.10** [master:03.10] Reject device-unsafe placement after quarantine
- [ ] **W103.11** [master:03.11] Recover only drained device generations
- [ ] **W103.12** [master:03.12] Track cross-GPU ownership and transfers
- [ ] **W103.13** [master:03.13] Prove no memoryless host-to-GPU spill
- [ ] **W103.14** [master:03.14] Stress concurrent session acquire/release
- [ ] **W103.15** [master:03.15] Certify live R9700/RX7800XT memory bounds

**Acceptance:** test authoritative runtime source at exact SHA; provide native/GPU/product evidence if relevant; no checkbox-only PASS.

## Batch 104 / primary — Original architecture / real runtime

- [ ] **W104.01** [master:04.01] Use actual immutable file-backed tensor bytes
- [ ] **W104.02** [master:04.02] Enforce transactional patch publication
- [ ] **W104.03** [master:04.03] Reconstruct base before patch reapply
- [ ] **W104.04** [master:04.04] Check patch toggle and removal rollback
- [ ] **W104.05** [master:04.05] Bound base-plus-patch-plus-staging memory
- [ ] **W104.06** [master:04.06] Resolve real native backend entrypoints
- [ ] **W104.07** [master:04.07] Exclude archived linker stubs
- [ ] **W104.08** [master:04.08] Validate model architecture metadata
- [ ] **W104.09** [master:04.09] Connect canonical REAP ROM loader
- [ ] **W104.10** [master:04.10] Connect native emulator execution
- [ ] **W104.11** [master:04.11] Verify MASM symbol ownership
- [ ] **W104.12** [master:04.12] Connect GPU tensor consumption
- [ ] **W104.13** [master:04.13] Verify CPU/GPU architecture parity
- [ ] **W104.14** [master:04.14] Test source-independent runtime reload
- [ ] **W104.15** [master:04.15] Produce original architecture runtime certificate

**Acceptance:** test authoritative runtime source at exact SHA; provide native/GPU/product evidence if relevant; no checkbox-only PASS.

## Batch 105 / primary — Expanded IDE / editor and GUI

- [ ] **W105.01** [master:05.01] Preserve dirty-state across failed save
- [ ] **W105.02** [master:05.02] Restore active tab selection on load failure
- [ ] **W105.03** [master:05.03] Validate all tab identity boundaries
- [ ] **W105.04** [master:05.04] Recover UTF-8 and unsaved document sessions
- [ ] **W105.05** [master:05.05] Test canonical GUI launcher from clean checkout
- [ ] **W105.06** [master:05.06] Run Win32 terminal lifecycle smoke
- [ ] **W105.07** [master:05.07] Run DAP launch/step/stop smoke
- [ ] **W105.08** [master:05.08] Verify browser HTTPS and DOM
- [ ] **W105.09** [master:05.09] Verify workspace indexing and file search
- [ ] **W105.10** [master:05.10] Verify model selector and backend discovery
- [ ] **W105.11** [master:05.11] Verify agent tool permissions and cancellation
- [ ] **W105.12** [master:05.12] Connect Sunshine lifecycle to IDE
- [ ] **W105.13** [master:05.13] Connect ScreenPilot vision inference
- [ ] **W105.14** [master:05.14] Run repeated IDE cold-start and shutdown
- [ ] **W105.15** [master:05.15] Certify editor+AI+agent E2E workflow

**Acceptance:** test authoritative runtime source at exact SHA; provide native/GPU/product evidence if relevant; no checkbox-only PASS.

## Batch 106 / primary — Production release / honest evidence

- [ ] **W106.01** [master:06.01] Parse-check release verification scripts
- [ ] **W106.02** [master:06.02] Reject certification without source SHA
- [ ] **W106.03** [master:06.03] Verify receipt-to-source identity
- [ ] **W106.04** [master:06.04] Check artifact length, checksum and mutation
- [ ] **W106.05** [master:06.05] Preserve failed-job logs
- [ ] **W106.06** [master:06.06] Generate CTest JUnit artifacts
- [ ] **W106.07** [master:06.07] Build Win32 native Release cleanly
- [ ] **W106.08** [master:06.08] Build Linux reference closure targets
- [ ] **W106.09** [master:06.09] Detect unresolved symbols and no-op stubs
- [ ] **W106.10** [master:06.10] Build independently reproducible package
- [ ] **W106.11** [master:06.11] Inventory shipping binary dependencies
- [ ] **W106.12** [master:06.12] Capture dual-GPU hardware receipts
- [ ] **W106.13** [master:06.13] Perform clean-machine installer smoke
- [ ] **W106.14** [master:06.14] Freeze signed release manifest and hashes
- [ ] **W106.15** [master:06.15] Publish only after all mandatory gates PASS

**Acceptance:** test authoritative runtime source at exact SHA; provide native/GPU/product evidence if relevant; no checkbox-only PASS.

## Batch 107 / primary — Inference and Vulkan foundations

- [ ] **W107.01** [master:07.01] Enumerate R9700 and RX7800XT physical adapters
- [ ] **W107.02** [master:08.01] Discover SSM architecture in model metadata
- [ ] **W107.03** [master:09.01] Validate expert count and active-expert metadata
- [ ] **W107.04** [master:10.01] Freeze CPU range-coder golden vectors
- [ ] **W107.05** [master:11.01] Record exact physical GPU identities
- [ ] **W107.06** [master:12.01] Choose deterministic scalar baseline
- [ ] **W107.07** [master:13.01] Reset KV metadata on new request
- [ ] **W107.08** [master:14.01] Parse tokenizer metadata safely
- [ ] **W107.09** [master:15.01] Identify supported dense GPT model
- [ ] **W107.10** [master:16.01] Bind loopback server lifecycle
- [ ] **W107.11** [master:17.01] Discover local provider endpoint
- [ ] **W107.12** [master:18.01] Validate tool schema
- [ ] **W107.13** [master:19.01] Launch debug adapter process
- [ ] **W107.14** [master:20.01] Create native child process
- [ ] **W107.15** [master:21.01] Load HTTPS site

**Acceptance:** test authoritative runtime source at exact SHA; provide native/GPU/product evidence if relevant; no checkbox-only PASS.

## Batch 108 / primary — Kernel and model correctness

- [ ] **W108.01** [master:22.01] Capture fresh screen frame
- [ ] **W108.02** [master:23.01] Locate canonical Sunshine implementation
- [ ] **W108.03** [master:24.01] Version ROM format
- [ ] **W108.04** [master:25.01] Define supported emulated targets
- [ ] **W108.05** [master:26.01] Select GGUF path
- [ ] **W108.06** [master:27.01] Resolve original tensor by model SHA
- [ ] **W108.07** [master:28.01] Initialize native TTS backend
- [ ] **W108.08** [master:29.01] Define config schema/version
- [ ] **W108.09** [master:30.01] Record branch head SHA
- [ ] **W108.10** [master:31.01] Record model loading cold time
- [ ] **W108.11** [master:07.02] Verify PCI and vendor identity
- [ ] **W108.12** [master:08.02] Map input projection tensor shapes
- [ ] **W108.13** [master:09.02] Compare router top-k indices
- [ ] **W108.14** [master:10.02] Validate Fenwick update arithmetic
- [ ] **W108.15** [master:11.02] Assign layers by available VRAM

**Acceptance:** test authoritative runtime source at exact SHA; provide native/GPU/product evidence if relevant; no checkbox-only PASS.

## Batch 109 / primary — Architecture and tokenizer cross-checks

- [ ] **W109.01** [master:12.02] Validate Q4_K unpacking
- [ ] **W109.02** [master:13.02] Reject overflow at max position
- [ ] **W109.03** [master:14.02] Validate vocabulary size
- [ ] **W109.04** [master:15.02] Identify Llama/Qwen attention
- [ ] **W109.05** [master:16.02] Implement model listing
- [ ] **W109.06** [master:17.02] Validate model listing schema
- [ ] **W109.07** [master:18.02] Check tool permission policy
- [ ] **W109.08** [master:19.02] Attach when advertised
- [ ] **W109.09** [master:20.02] Apply requested cwd
- [ ] **W109.10** [master:21.02] Handle certificate errors
- [ ] **W109.11** [master:22.02] Authenticate capture session
- [ ] **W109.12** [master:23.02] Identify build target
- [ ] **W109.13** [master:24.02] Bind source model SHA
- [ ] **W109.14** [master:25.02] Load canonical emulator implementation
- [ ] **W109.15** [master:26.02] Enumerate GGUF shards

**Acceptance:** test authoritative runtime source at exact SHA; provide native/GPU/product evidence if relevant; no checkbox-only PASS.

## Batch 110 / primary — Providers and runtime services

- [ ] **W110.01** [master:27.02] Validate patch type
- [ ] **W110.02** [master:28.02] Enumerate installed voices
- [ ] **W110.03** [master:29.02] Load persisted settings
- [ ] **W110.04** [master:30.02] Deduplicate redundant CI triggers
- [ ] **W110.05** [master:31.02] Record REAPSELF package loading time
- [ ] **W110.06** [master:07.03] Validate Q4_K packed block geometry
- [ ] **W110.07** [master:08.03] Implement depthwise causal conv1d
- [ ] **W110.08** [master:09.03] Verify expert weight quantization
- [ ] **W110.09** [master:10.03] Match Fenwick rescale threshold
- [ ] **W110.10** [master:11.03] Enforce per-device residency limits
- [ ] **W110.11** [master:12.03] Validate Q6_K unpacking
- [ ] **W110.12** [master:13.03] Isolate concurrent session KV
- [ ] **W110.13** [master:14.03] Preserve architecture special tokens
- [ ] **W110.14** [master:15.03] Identify Nemotron hybrid blocks
- [ ] **W110.15** [master:16.03] Validate completion request JSON

**Acceptance:** test authoritative runtime source at exact SHA; provide native/GPU/product evidence if relevant; no checkbox-only PASS.

## Batch 111 / kicker — Agent tool and debug workflows

- [ ] **W111.01** [master:17.03] Select provider model
- [ ] **W111.02** [master:18.03] Bind authorized model endpoint
- [ ] **W111.03** [master:19.03] Set and clear breakpoints
- [ ] **W111.04** [master:20.03] Inject environment block
- [ ] **W111.05** [master:21.03] Navigate forward/back
- [ ] **W111.06** [master:22.03] Enforce user action permissions
- [ ] **W111.07** [master:23.03] Link native IDE command
- [ ] **W111.08** [master:24.03] Enumerate stored tensors
- [ ] **W111.09** [master:25.03] Implement memory address model
- [ ] **W111.10** [master:26.03] Select REAP package
- [ ] **W111.11** [master:27.03] Validate patch range
- [ ] **W111.12** [master:28.03] Select requested voice
- [ ] **W111.13** [master:29.03] Apply environment overrides
- [ ] **W111.14** [master:30.03] Compile clean Win32 Release
- [ ] **W111.15** [master:31.03] Measure cold prefill TPS

**Acceptance:** test authoritative runtime source at exact SHA; provide native/GPU/product evidence if relevant; no checkbox-only PASS.

## Batch 112 / kicker — Terminal/browser/native IDE kicker

- [ ] **W112.01** [master:07.04] Verify Q4_K block-wise dot products
- [ ] **W112.02** [master:08.04] Verify convolution padding boundaries
- [ ] **W112.03** [master:09.04] Implement safe expert GEMV dispatch
- [ ] **W112.04** [master:10.04] Verify initial range-code bytes
- [ ] **W112.05** [master:11.04] Avoid duplicate tensor uploads
- [ ] **W112.06** [master:12.04] Validate MXFP4 decoding
- [ ] **W112.07** [master:13.04] Validate prefill-to-decode handoff
- [ ] **W112.08** [master:14.04] Handle Harmony and plain templates
- [ ] **W112.09** [master:15.04] Identify GPT-OSS MoE
- [ ] **W112.10** [master:16.04] Validate chat template selection
- [ ] **W112.11** [master:17.04] Forward generation request
- [ ] **W112.12** [master:18.04] Track per-agent conversation
- [ ] **W112.13** [master:19.04] Verify conditional breakpoint handling
- [ ] **W112.14** [master:20.04] Write stdin reliably
- [ ] **W112.15** [master:21.04] Expose DOM title

**Acceptance:** test authoritative runtime source at exact SHA; provide native/GPU/product evidence if relevant; no checkbox-only PASS.

## Batch 113 / kicker — ScreenPilot/Sunshine/voice kicker

- [ ] **W113.01** [master:22.04] Reject stale screenshot
- [ ] **W113.02** [master:23.04] Expose configuration surface
- [ ] **W113.03** [master:24.04] Preserve reconstruction metadata
- [ ] **W113.04** [master:25.04] Implement CPU/device register abstraction
- [ ] **W113.05** [master:26.04] Select REAPSELF package
- [ ] **W113.06** [master:27.04] Bound patch allocation
- [ ] **W113.07** [master:28.04] Normalize UTF-8 input
- [ ] **W113.08** [master:29.04] Apply CLI precedence
- [ ] **W113.09** [master:30.04] Compile independent C++17 tests
- [ ] **W113.10** [master:31.04] Measure warm prefill TPS
- [ ] **W113.11** [master:07.05] Validate Q6_K scales and zero points
- [ ] **W113.12** [master:08.05] Verify recurrent scan state
- [ ] **W113.13** [master:09.05] Verify routing permutation
- [ ] **W113.14** [master:10.05] Verify cumulative model lookup
- [ ] **W113.15** [master:11.05] Bind KV buffers to owning device

**Acceptance:** test authoritative runtime source at exact SHA; provide native/GPU/product evidence if relevant; no checkbox-only PASS.

## Batch 114 / kicker — Package integrity and memoryless kicker

- [ ] **W114.01** [master:12.05] Verify norm operations
- [ ] **W114.02** [master:13.05] Test per-token KV append
- [ ] **W114.03** [master:14.05] Verify token-to-byte decode
- [ ] **W114.04** [master:15.05] Identify SSM/Mamba topology
- [ ] **W114.05** [master:16.05] Stream valid SSE events
- [ ] **W114.06** [master:17.05] Receive streaming SSE
- [ ] **W114.07** [master:18.05] Constrain tool recursion
- [ ] **W114.08** [master:19.05] Step over
- [ ] **W114.09** [master:20.05] Capture stdout
- [ ] **W114.10** [master:21.05] Expose DOM body
- [ ] **W114.11** [master:22.05] Preserve monitor geometry
- [ ] **W114.12** [master:23.05] Start and stop engine safely
- [ ] **W114.13** [master:24.05] Validate physical offsets
- [ ] **W114.14** [master:25.05] Decode valid instructions
- [ ] **W114.15** [master:26.05] Select ROM image

**Acceptance:** test authoritative runtime source at exact SHA; provide native/GPU/product evidence if relevant; no checkbox-only PASS.

## Batch 115 / kicker — Dual AMD GPU stability kicker

- [ ] **W115.01** [master:27.05] Apply patch transactionally
- [ ] **W115.02** [master:28.05] Handle punctuation and pauses
- [ ] **W115.03** [master:29.05] Reject invalid GPU selection
- [ ] **W115.04** [master:30.05] Register complete CTest suite
- [ ] **W115.05** [master:31.05] Measure sustained decode TPS
- [ ] **W115.06** [master:07.06] Compare Vulkan GEMV output to scalar CPU
- [ ] **W115.07** [master:08.06] Handle state reset on new request
- [ ] **W115.08** [master:09.06] Implement bounded dispatch batching
- [ ] **W115.09** [master:10.06] Verify bitstream termination
- [ ] **W115.10** [master:11.06] Synchronize cross-device transfers
- [ ] **W115.11** [master:12.06] Verify attention score and softmax
- [ ] **W115.12** [master:13.06] Test attention over cached keys
- [ ] **W115.13** [master:14.06] Handle split UTF-8 sequences
- [ ] **W115.14** [master:15.06] Validate tensor-name mapping
- [ ] **W115.15** [master:16.06] Handle cancellation/disconnect

**Acceptance:** test authoritative runtime source at exact SHA; provide native/GPU/product evidence if relevant; no checkbox-only PASS.

## Batch 116 / kicker — GPU kernel completeness kicker

- [ ] **W116.01** [master:17.06] Handle empty chunks
- [ ] **W116.02** [master:18.06] Capture stdout/stderr separately
- [ ] **W116.03** [master:19.06] Step into
- [ ] **W116.04** [master:20.06] Capture stderr
- [ ] **W116.05** [master:21.06] Implement limited JS bridge
- [ ] **W116.06** [master:22.06] Calibrate DPI scaling
- [ ] **W116.07** [master:23.06] Validate capture/display pipeline
- [ ] **W116.08** [master:24.06] Verify ROM manifest checksum
- [ ] **W116.09** [master:25.06] Trap invalid instructions
- [ ] **W116.10** [master:26.06] Validate container metadata
- [ ] **W116.11** [master:27.06] Rollback after read failure
- [ ] **W116.12** [master:28.06] Stream synthesized samples
- [ ] **W116.13** [master:29.06] Validate model paths
- [ ] **W116.14** [master:30.06] Retain JUnit and failure logs
- [ ] **W116.15** [master:31.06] Record RAM/VRAM peak

**Acceptance:** test authoritative runtime source at exact SHA; provide native/GPU/product evidence if relevant; no checkbox-only PASS.

## Batch 117 / kicker — CI/source provenance kicker

- [ ] **W117.01** [master:07.07] Bound shader dispatch dimensions
- [ ] **W117.02** [master:08.07] Reject state dimension overflow
- [ ] **W117.03** [master:09.07] Synchronize expert output reduction
- [ ] **W117.04** [master:10.07] Validate GPU block offsets
- [ ] **W117.05** [master:11.07] Track command-buffer ownership
- [ ] **W117.06** [master:12.07] Verify RoPE positions
- [ ] **W117.07** [master:13.07] Test cache layout across GQA heads
- [ ] **W117.08** [master:14.07] Reject invalid continuation bytes
- [ ] **W117.09** [master:15.07] Validate head count and GQA factors
- [ ] **W117.10** [master:16.07] Enforce concurrent request admission
- [ ] **W117.11** [master:17.07] Handle malformed JSON chunks
- [ ] **W117.12** [master:18.07] Return exact process exit code
- [ ] **W117.13** [master:19.07] Step out
- [ ] **W117.14** [master:20.07] Report exact exit code
- [ ] **W117.15** [master:21.07] Prevent cross-origin leakage

**Acceptance:** test authoritative runtime source at exact SHA; provide native/GPU/product evidence if relevant; no checkbox-only PASS.

## Batch 118 / kicker — Performance and soak kicker

- [ ] **W118.01** [master:22.07] Support multi-monitor coordinates
- [ ] **W118.02** [master:23.07] Validate input routing
- [ ] **W118.03** [master:24.07] Reject corrupt ROM input
- [ ] **W118.04** [master:25.07] Validate resource bounds
- [ ] **W118.05** [master:26.07] Validate tokenizer compatibility
- [ ] **W118.06** [master:27.07] Reconstruct immutable base
- [ ] **W118.07** [master:28.07] Cancel synthesis
- [ ] **W118.08** [master:29.07] Validate server endpoints
- [ ] **W118.09** [master:30.07] Enumerate linked native symbols
- [ ] **W118.10** [master:31.07] Record GPU submissions per token
- [ ] **W118.11** [master:07.08] Reject zero-size dispatch
- [ ] **W118.12** [master:08.08] Support chunked prefill
- [ ] **W118.13** [master:09.08] Recover from injected device loss
- [ ] **W118.14** [master:10.08] Reject truncated block transfer
- [ ] **W118.15** [master:11.08] Test draft/target split

**Acceptance:** test authoritative runtime source at exact SHA; provide native/GPU/product evidence if relevant; no checkbox-only PASS.

## Batch 119 / kicker — Security/installer kicker

- [ ] **W119.01** [master:12.08] Verify MoE router and expert GEMV
- [ ] **W119.02** [master:13.08] Handle cancellation cleanup
- [ ] **W119.03** [master:14.08] Handle cancellation mid-codepoint
- [ ] **W119.04** [master:15.08] Validate layer index bounds
- [ ] **W119.05** [master:16.08] Reject oversized payloads
- [ ] **W119.06** [master:17.08] Cancel in-flight request
- [ ] **W119.07** [master:18.08] Apply tool-call timeout
- [ ] **W119.08** [master:19.08] Pause and continue
- [ ] **W119.09** [master:20.08] Support Unicode output
- [ ] **W119.10** [master:21.08] Cancel navigation
- [ ] **W119.11** [master:22.08] Connect actual vision model
- [ ] **W119.12** [master:23.08] Constrain network exposure
- [ ] **W119.13** [master:24.08] Support stream-only ROM loader
- [ ] **W119.14** [master:25.08] Test deterministic execution
- [ ] **W119.15** [master:26.08] Determine architecture

**Acceptance:** test authoritative runtime source at exact SHA; provide native/GPU/product evidence if relevant; no checkbox-only PASS.

## Batch 120 / kicker — Final release cross-check kicker

- [ ] **W120.01** [master:27.08] Avoid patch ordering drift
- [ ] **W120.02** [master:28.08] Reject empty text
- [ ] **W120.03** [master:29.08] Migrate old configuration
- [ ] **W120.04** [master:30.08] Identify reachable no-op stubs
- [ ] **W120.05** [master:31.08] Measure cache hit ratio
- [ ] **W120.06** [master:07.09] Test 5632-to-32000 lm_head geometry
- [ ] **W120.07** [master:08.09] Support token-by-token decode
- [ ] **W120.08** [master:09.09] Quarantine only failing GPU
- [ ] **W120.09** [master:10.09] Handle GPU decoder cancellation
- [ ] **W120.10** [master:11.09] Test device-specific quarantine
- [ ] **W120.11** [master:12.09] Verify SSM state updates
- [ ] **W120.12** [master:13.09] Handle unload/reload cleanup
- [ ] **W120.13** [master:14.09] Apply EOS and stop sequences
- [ ] **W120.14** [master:15.09] Validate FFN dimensions
- [ ] **W120.15** [master:16.09] Bound worker threads

**Acceptance:** test authoritative runtime source at exact SHA; provide native/GPU/product evidence if relevant; no checkbox-only PASS.

## Backlog arithmetic and incomplete systems

This rotation draws 300 unique entries from the existing 465-target master; those 465 are the denominator until requirements are genuinely resolved or deliberately re-scoped. The 48 Beaconism requirements in `complete_ide_subsystem_and_backend_exit_matrix_20261207.md` and full `36_subsystem_backend_definition_of_done_20261207.md` remain mandatory independently. Include REAP/REAPSELF, Deep2 CPU/Vulkan/SSM/MoE/KV/attention, Beaconism/Elastic, model-loader, architecture/ROM/emulator, AMD multi-GPU, IDE/editor/LSP/DAP/terminal/browser, agents/providers/MCP, ScreenPilot/Sunshine/audio, MASM/native build, security, CI, installer and production release.

**Current unresolved blockers:** Deep2 concurrent PR integration and GPU logits parity; real `STARTUP.ps1` child/window/teardown receipt; GPU entropy full parity, native SSM/MoE; Beaconism lifetime/dual AMD hardware stress; fully functional IDE workflows and clean installation. Never force push or mark production ready based on docs.
