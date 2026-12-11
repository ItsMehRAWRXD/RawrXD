# Wave 27 — B261–B280: 10 primary + 10 kicker × 15 canonical acceptance targets

**Scheduling only, NOT 300 finished implementations.** Based on canonical 465 unique master IDs and pinned Wave 26 B241–B260 from PR #249. This 300-item complement plus that pinned 300-item wave covers **all 465 canonical master IDs**. All checks UNCHECKED; `PROMOTE=0`. Core six ledgers are first, then every master target omitted from the pinned previous wave, followed by source/test/hardware rechecks.

## First 3 of 15 targets per six principal ledgers

| Ledger | First 3 requirement IDs |
|---|---|
| REAPSELF canonical codec | W261.01 → 01.01: Prove package-only reconstruction with original GGUF absent; W261.02 → 01.02: Confirm RAW and ZERO codec byte parity; W261.03 → 01.03: Confirm CONSTANT and REPEAT codec byte parity |
| Deep2 engine and parity | W262.01 → 02.01: Capture CPU reference prefill logits; W262.02 → 02.02: Capture native prefill logits; W262.03 → 02.03: Report first-divergent token/op |
| Beaconism lifetime and accounting | W263.01 → 03.01: Enforce generation-qualified admission/release; W263.02 → 03.02: Reject stale/double lease release; W263.03 → 03.03: Coalesce same-tensor concurrent acquisitions |
| Original architecture and ROM | W264.01 → 04.01: Use actual immutable file-backed tensor bytes; W264.02 → 04.02: Enforce transactional patch publication; W264.03 → 04.03: Reconstruct base before patch reapply |
| Expanded IDE developer workflows | W265.01 → 05.01: Preserve dirty-state across failed save; W265.02 → 05.02: Restore active tab selection on load failure; W265.03 → 05.03: Validate all tab identity boundaries |
| Production release and receipts | W266.01 → 06.01: Parse-check release verification scripts; W266.02 → 06.02: Reject certification without source SHA; W266.03 → 06.03: Verify receipt-to-source identity |

## Evidence acceptance

Each item needs a source commit, named native test, raw result, and Windows GUI / R9700 + RX7800XT hardware receipts when relevant. A checkbox or passing structural inventory script proves no runtime correctness. Deep2 concurrency and native numerical parity, original launcher interactive lifecycle, Beaconism BEA-01–48, REAPSELF GPU entropy, SSM/MoE and clean installer remain blockers.

## Batch 261 / primary — REAPSELF canonical codec

- [ ] **W261.01** [master:01.01] Prove package-only reconstruction with original GGUF absent
- [ ] **W261.02** [master:01.02] Confirm RAW and ZERO codec byte parity
- [ ] **W261.03** [master:01.03] Confirm CONSTANT and REPEAT codec byte parity
- [ ] **W261.04** [master:01.04] Confirm DICTIONARY reference bounds
- [ ] **W261.05** [master:01.05] Confirm BITPACK and DELTA parity
- [ ] **W261.06** [master:01.06] Confirm RLE and LZ parity
- [ ] **W261.07** [master:01.07] Prove range-entropy decoder exactness
- [ ] **W261.08** [master:01.08] Verify GPU Fenwick decoder against CPU on every record
- [ ] **W261.09** [master:01.09] Reject corrupt record before output publication
- [ ] **W261.10** [master:01.10] Bound transient scratch workspace
- [ ] **W261.11** [master:01.11] Enforce host-only Beaconism admission in memoryless mode
- [ ] **W261.12** [master:01.12] Release generation-qualified reservations on every exit
- [ ] **W261.13** [master:01.13] Verify package identity and L2 checksums
- [ ] **W261.14** [master:01.14] Connect device-resident reconstruction to consumers
- [ ] **W261.15** [master:01.15] Produce reproducible standalone REAPSELF certificate

Exit: exact-SHA source, executable test, raw receipt, relevant Windows/AMD proof.

## Batch 262 / primary — Deep2 engine and parity

- [ ] **W262.01** [master:02.01] Capture CPU reference prefill logits
- [ ] **W262.02** [master:02.02] Capture native prefill logits
- [ ] **W262.03** [master:02.03] Report first-divergent token/op
- [ ] **W262.04** [master:02.04] Verify Q4_K lm_head GEMV parity
- [ ] **W262.05** [master:02.05] Verify Q6_K dequant/GEMV parity
- [ ] **W262.06** [master:02.06] Verify MXFP4 router/expert parity
- [ ] **W262.07** [master:02.07] Complete SSM causal convolution
- [ ] **W262.08** [master:02.08] Complete SSM recurrent update
- [ ] **W262.09** [master:02.09] Complete gated attention parity
- [ ] **W262.10** [master:02.10] Enable safe native Vulkan MoE routing
- [ ] **W262.11** [master:02.11] Prove persistent KV read/write ownership
- [ ] **W262.12** [master:02.12] Verify multistep prefill-to-decode parity
- [ ] **W262.13** [master:02.13] Sustain dual-GPU decoding without fallback
- [ ] **W262.14** [master:02.14] Measure decode TPS and memory at fixed SHA
- [ ] **W262.15** [master:02.15] Issue R19/R20 native runtime acceptance receipts

Exit: exact-SHA source, executable test, raw receipt, relevant Windows/AMD proof.

## Batch 263 / primary — Beaconism lifetime and accounting

- [ ] **W263.01** [master:03.01] Enforce generation-qualified admission/release
- [ ] **W263.02** [master:03.02] Reject stale/double lease release
- [ ] **W263.03** [master:03.03] Coalesce same-tensor concurrent acquisitions
- [ ] **W263.04** [master:03.04] Preserve pinned residency through eviction
- [ ] **W263.05** [master:03.05] Bound prefetch queue and cancellation
- [ ] **W263.06** [master:03.06] Drain shutdown futures before destruction
- [ ] **W263.07** [master:03.07] Verify reentrant observer callbacks
- [ ] **W263.08** [master:03.08] Account RAM alignment and mapped bytes
- [ ] **W263.09** [master:03.09] Account external GPU reservations
- [ ] **W263.10** [master:03.10] Reject device-unsafe placement after quarantine
- [ ] **W263.11** [master:03.11] Recover only drained device generations
- [ ] **W263.12** [master:03.12] Track cross-GPU ownership and transfers
- [ ] **W263.13** [master:03.13] Prove no memoryless host-to-GPU spill
- [ ] **W263.14** [master:03.14] Stress concurrent session acquire/release
- [ ] **W263.15** [master:03.15] Certify live R9700/RX7800XT memory bounds

Exit: exact-SHA source, executable test, raw receipt, relevant Windows/AMD proof.

## Batch 264 / primary — Original architecture and ROM

- [ ] **W264.01** [master:04.01] Use actual immutable file-backed tensor bytes
- [ ] **W264.02** [master:04.02] Enforce transactional patch publication
- [ ] **W264.03** [master:04.03] Reconstruct base before patch reapply
- [ ] **W264.04** [master:04.04] Check patch toggle and removal rollback
- [ ] **W264.05** [master:04.05] Bound base-plus-patch-plus-staging memory
- [ ] **W264.06** [master:04.06] Resolve real native backend entrypoints
- [ ] **W264.07** [master:04.07] Exclude archived linker stubs
- [ ] **W264.08** [master:04.08] Validate model architecture metadata
- [ ] **W264.09** [master:04.09] Connect canonical REAP ROM loader
- [ ] **W264.10** [master:04.10] Connect native emulator execution
- [ ] **W264.11** [master:04.11] Verify MASM symbol ownership
- [ ] **W264.12** [master:04.12] Connect GPU tensor consumption
- [ ] **W264.13** [master:04.13] Verify CPU/GPU architecture parity
- [ ] **W264.14** [master:04.14] Test source-independent runtime reload
- [ ] **W264.15** [master:04.15] Produce original architecture runtime certificate

Exit: exact-SHA source, executable test, raw receipt, relevant Windows/AMD proof.

## Batch 265 / primary — Expanded IDE developer workflows

- [ ] **W265.01** [master:05.01] Preserve dirty-state across failed save
- [ ] **W265.02** [master:05.02] Restore active tab selection on load failure
- [ ] **W265.03** [master:05.03] Validate all tab identity boundaries
- [ ] **W265.04** [master:05.04] Recover UTF-8 and unsaved document sessions
- [ ] **W265.05** [master:05.05] Test canonical GUI launcher from clean checkout
- [ ] **W265.06** [master:05.06] Run Win32 terminal lifecycle smoke
- [ ] **W265.07** [master:05.07] Run DAP launch/step/stop smoke
- [ ] **W265.08** [master:05.08] Verify browser HTTPS and DOM
- [ ] **W265.09** [master:05.09] Verify workspace indexing and file search
- [ ] **W265.10** [master:05.10] Verify model selector and backend discovery
- [ ] **W265.11** [master:05.11] Verify agent tool permissions and cancellation
- [ ] **W265.12** [master:05.12] Connect Sunshine lifecycle to IDE
- [ ] **W265.13** [master:05.13] Connect ScreenPilot vision inference
- [ ] **W265.14** [master:05.14] Run repeated IDE cold-start and shutdown
- [ ] **W265.15** [master:05.15] Certify editor+AI+agent E2E workflow

Exit: exact-SHA source, executable test, raw receipt, relevant Windows/AMD proof.

## Batch 266 / primary — Production release and receipts

- [ ] **W266.01** [master:06.01] Parse-check release verification scripts
- [ ] **W266.02** [master:06.02] Reject certification without source SHA
- [ ] **W266.03** [master:06.03] Verify receipt-to-source identity
- [ ] **W266.04** [master:06.04] Check artifact length, checksum and mutation
- [ ] **W266.05** [master:06.05] Preserve failed-job logs
- [ ] **W266.06** [master:06.06] Generate CTest JUnit artifacts
- [ ] **W266.07** [master:06.07] Build Win32 native Release cleanly
- [ ] **W266.08** [master:06.08] Build Linux reference closure targets
- [ ] **W266.09** [master:06.09] Detect unresolved symbols and no-op stubs
- [ ] **W266.10** [master:06.10] Build independently reproducible package
- [ ] **W266.11** [master:06.11] Inventory shipping binary dependencies
- [ ] **W266.12** [master:06.12] Capture dual-GPU hardware receipts
- [ ] **W266.13** [master:06.13] Perform clean-machine installer smoke
- [ ] **W266.14** [master:06.14] Freeze signed release manifest and hashes
- [ ] **W266.15** [master:06.15] Publish only after all mandatory gates PASS

Exit: exact-SHA source, executable test, raw receipt, relevant Windows/AMD proof.

## Batch 267 / primary — Previously omitted master gates I

- [ ] **W267.01** [master:07.13] Test async fence completion
- [ ] **W267.02** [master:07.14] Benchmark warm/cold GPU decode
- [ ] **W267.03** [master:07.15] Publish Q4/Q6 GPU parity receipt
- [ ] **W267.04** [master:08.10] Synchronize SSM buffers with KV path
- [ ] **W267.05** [master:08.11] Compare CPU and GPU SSM outputs
- [ ] **W267.06** [master:08.12] Test two concurrent SSM sessions
- [ ] **W267.07** [master:08.13] Test cancellation mid-scan
- [ ] **W267.08** [master:08.14] Measure SSM throughput
- [ ] **W267.09** [master:08.15] Publish SSM GPU certificate
- [ ] **W267.10** [master:09.10] Free stale command buffers
- [ ] **W267.11** [master:09.11] Recompute state after fallback
- [ ] **W267.12** [master:09.12] Test 24/128 expert reduction semantics
- [ ] **W267.13** [master:09.13] Compare original/reduced coherent generation
- [ ] **W267.14** [master:09.14] Run 1K-token MoE endurance
- [ ] **W267.15** [master:09.15] Publish device-loss-free MoE receipt

Exit: exact-SHA source, executable test, raw receipt, relevant Windows/AMD proof.

## Batch 268 / primary — Previously omitted master gates II

- [ ] **W268.01** [master:10.10] Compare all entropy blocks to CPU
- [ ] **W268.02** [master:10.11] Investigate historical 563/566 failures
- [ ] **W268.03** [master:10.12] Prohibit silent CPU fallback in certified path
- [ ] **W268.04** [master:10.13] Reduce decoded host staging
- [ ] **W268.05** [master:10.14] Verify GPU lease handoff
- [ ] **W268.06** [master:10.15] Publish full-parity entropy receipt
- [ ] **W268.07** [master:11.10] Rebalance after device loss
- [ ] **W268.08** [master:11.11] Verify single-GPU fallback quality
- [ ] **W268.09** [master:11.12] Run concurrent agent decode
- [ ] **W268.10** [master:11.13] Measure dual-GPU throughput
- [ ] **W268.11** [master:11.14] Measure transfer overhead
- [ ] **W268.12** [master:11.15] Issue dual-GPU acceptance receipt
- [ ] **W268.13** [master:12.10] Verify entropy decode reference
- [ ] **W268.14** [master:12.11] Verify tokenizer encode/decode
- [ ] **W268.15** [master:12.12] Measure thread scaling

Exit: exact-SHA source, executable test, raw receipt, relevant Windows/AMD proof.

## Batch 269 / primary — Previously omitted master gates III

- [ ] **W269.01** [master:12.13] Detect nonfinite logits
- [ ] **W269.02** [master:12.14] Check CPU fallback ownership
- [ ] **W269.03** [master:12.15] Publish scalar reference hash
- [ ] **W269.04** [master:13.10] Verify truncated-context policy
- [ ] **W269.05** [master:13.11] Verify dual-GPU KV owner
- [ ] **W269.06** [master:13.12] Test 100K-token metadata bounds
- [ ] **W269.07** [master:13.13] Compare GPU/CPU cache parity
- [ ] **W269.08** [master:13.14] Stress 1000 session reuses
- [ ] **W269.09** [master:13.15] Publish KV lifecycle receipt
- [ ] **W269.10** [master:14.10] Prevent duplicate streamed bytes
- [ ] **W269.11** [master:14.11] Verify server/client stream agreement
- [ ] **W269.12** [master:14.12] Compare reference token IDs
- [ ] **W269.13** [master:14.13] Test troublesome model templates
- [ ] **W269.14** [master:14.14] Run long Unicode generation
- [ ] **W269.15** [master:14.15] Publish tokenizer acceptance

Exit: exact-SHA source, executable test, raw receipt, relevant Windows/AMD proof.

## Batch 270 / primary — Previously omitted master gates IV

- [ ] **W270.01** [master:15.10] Reject unsupported metadata explicitly
- [ ] **W270.02** [master:15.11] Load known reference prompts
- [ ] **W270.03** [master:15.12] Compare CPU logits
- [ ] **W270.04** [master:15.13] Compare Vulkan logits
- [ ] **W270.05** [master:15.14] Record per-family limitations
- [ ] **W270.06** [master:15.15] Publish architecture support matrix
- [ ] **W270.07** [master:16.10] Provide model load/unload feedback
- [ ] **W270.08** [master:16.11] Enforce authentication on exposed ports
- [ ] **W270.09** [master:16.12] Validate tool-call responses
- [ ] **W270.10** [master:16.13] Handle request timeouts
- [ ] **W270.11** [master:16.14] Run sustained 100-client test
- [ ] **W270.12** [master:16.15] Publish server compatibility receipt
- [ ] **W270.13** [master:17.10] Enforce timeout
- [ ] **W270.14** [master:17.11] Prevent duplicate emitted tokens
- [ ] **W270.15** [master:17.12] Expose provider health to UI

Exit: exact-SHA source, executable test, raw receipt, relevant Windows/AMD proof.

## Batch 271 / kicker — Previously omitted master gates V

- [ ] **W271.01** [master:17.13] Integrate agent execution
- [ ] **W271.02** [master:17.14] Record provider fallback reason
- [ ] **W271.03** [master:17.15] Publish Colibri E2E receipt
- [ ] **W271.04** [master:18.10] Prevent stale result reuse
- [ ] **W271.05** [master:18.11] Support workspace file operations
- [ ] **W271.06** [master:18.12] Support browser and debugger tools
- [ ] **W271.07** [master:18.13] Test repeated tool-failure recovery
- [ ] **W271.08** [master:18.14] Benchmark cold and warm runs
- [ ] **W271.09** [master:18.15] Publish agent reliability receipt
- [ ] **W271.10** [master:19.10] Inspect variables and threads
- [ ] **W271.11** [master:19.11] Capture debugger stdout/stderr
- [ ] **W271.12** [master:19.12] Propagate target exit status
- [ ] **W271.13** [master:19.13] Restart debug session
- [ ] **W271.14** [master:19.14] Clean stale debug resources
- [ ] **W271.15** [master:19.15] Publish DAP integration receipt

Exit: exact-SHA source, executable test, raw receipt, relevant Windows/AMD proof.

## Batch 272 / kicker — Previously omitted master gates VI

- [ ] **W272.01** [master:20.10] Terminate orphan child
- [ ] **W272.02** [master:20.11] Resize terminal viewport
- [ ] **W272.03** [master:20.12] Select shell profile
- [ ] **W272.04** [master:20.13] Reopen terminal session
- [ ] **W272.05** [master:20.14] Stress repeated command execution
- [ ] **W272.06** [master:20.15] Publish terminal acceptance
- [ ] **W272.07** [master:21.10] Dispose navigation callbacks
- [ ] **W272.08** [master:21.11] Isolate browser sessions
- [ ] **W272.09** [master:21.12] Invoke browser agent tool
- [ ] **W272.10** [master:21.13] Observe WebView dependency packaging
- [ ] **W272.11** [master:21.14] Test repeated open/close
- [ ] **W272.12** [master:21.15] Publish browser acceptance
- [ ] **W272.13** [master:22.10] Plan bounded actions
- [ ] **W272.14** [master:22.11] Validate mouse coordinates
- [ ] **W272.15** [master:22.12] Validate keyboard action policy

Exit: exact-SHA source, executable test, raw receipt, relevant Windows/AMD proof.

## Batch 273 / kicker — Previously omitted master gates VII

- [ ] **W273.01** [master:22.13] Cancel in-progress action
- [ ] **W273.02** [master:22.14] Stress see-reason-act loop
- [ ] **W273.03** [master:22.15] Publish visual inference E2E receipt
- [ ] **W273.04** [master:23.10] Handle reconnect
- [ ] **W273.05** [master:23.11] Handle display resolution change
- [ ] **W273.06** [master:23.12] Handle encoder failure
- [ ] **W273.07** [master:23.13] Test Windows runtime lifecycle
- [ ] **W273.08** [master:23.14] Package required components
- [ ] **W273.09** [master:23.15] Publish Sunshine acceptance
- [ ] **W273.10** [master:24.10] Connect REAPSELF records
- [ ] **W273.11** [master:24.11] Connect Deep2 runtime
- [ ] **W273.12** [master:24.12] Support format migration
- [ ] **W273.13** [master:24.13] Prove exact reconstruction where promised
- [ ] **W273.14** [master:24.14] Test memory-bounded ROM decode
- [ ] **W273.15** [master:24.15] Publish ROM certification

Exit: exact-SHA source, executable test, raw receipt, relevant Windows/AMD proof.

## Batch 274 / kicker — Previously omitted master gates VIII

- [ ] **W274.01** [master:25.10] Connect DAP debugger
- [ ] **W274.02** [master:25.11] Connect IDE view
- [ ] **W274.03** [master:25.12] Integrate ROM model loader
- [ ] **W274.04** [master:25.13] Handle unsupported target explicitly
- [ ] **W274.05** [master:25.14] Test real representative workload
- [ ] **W274.06** [master:25.15] Publish emulator certificate
- [ ] **W274.07** [master:26.10] Request residency admission
- [ ] **W274.08** [master:26.11] Report progress
- [ ] **W274.09** [master:26.12] Support cancellation
- [ ] **W274.10** [master:26.13] Handle clean unload
- [ ] **W274.11** [master:26.14] Recover from bad package
- [ ] **W274.12** [master:26.15] Publish loader support matrix
- [ ] **W274.13** [master:27.10] Invalidate GPU residency
- [ ] **W274.14** [master:27.11] Coordinate active requests
- [ ] **W274.15** [master:27.12] Reject stale model identity

Exit: exact-SHA source, executable test, raw receipt, relevant Windows/AMD proof.

## Batch 275 / kicker — Previously omitted master gates IX

- [ ] **W275.01** [master:27.13] Exercise concurrent patch attempts
- [ ] **W275.02** [master:27.14] Remove archived no-op patch symbols
- [ ] **W275.03** [master:27.15] Publish patch correctness receipt
- [ ] **W275.04** [master:28.10] Recover after TTS failure
- [ ] **W275.05** [master:28.11] Release audio buffers
- [ ] **W275.06** [master:28.12] Expose IDE UI control
- [ ] **W275.07** [master:28.13] Expose agent tool safely
- [ ] **W275.08** [master:28.14] Test 100 repeated syntheses
- [ ] **W275.09** [master:28.15] Publish TTS acceptance
- [ ] **W275.10** [master:29.10] Verify nonce uniqueness
- [ ] **W275.11** [master:29.11] Verify key lifecycle
- [ ] **W275.12** [master:29.12] Reject tampered encrypted package
- [ ] **W275.13** [master:29.13] Detect embedded secrets
- [ ] **W275.14** [master:29.14] Validate dependency provenance
- [ ] **W275.15** [master:29.15] Publish config and security receipts

Exit: exact-SHA source, executable test, raw receipt, relevant Windows/AMD proof.

## Batch 276 / kicker — Previously omitted master gates X

- [ ] **W276.01** [master:30.10] Exclude archived reference objects
- [ ] **W276.02** [master:30.11] Inventory runtime dependencies
- [ ] **W276.03** [master:30.12] Build portable artifact
- [ ] **W276.04** [master:30.13] Generate artifact SHA-256 manifest
- [ ] **W276.05** [master:30.14] Perform clean checkout smoke
- [ ] **W276.06** [master:30.15] Block promotion on missing evidence
- [ ] **W276.07** [master:31.10] Run R9700-only endurance
- [ ] **W276.08** [master:31.11] Run RX7800XT-only endurance
- [ ] **W276.09** [master:31.12] Run dual-GPU endurance
- [ ] **W276.10** [master:31.13] Run cancellation/device-loss storm
- [ ] **W276.11** [master:31.14] Verify source-bound all-green receipts
- [ ] **W276.12** [master:31.15] Freeze signed production certificate
- [ ] **W276.13** [master:07.01] Enumerate R9700 and RX7800XT physical adapters
- [ ] **W276.14** [master:07.02] Verify PCI and vendor identity
- [ ] **W276.15** [master:07.03] Validate Q4_K packed block geometry

Exit: exact-SHA source, executable test, raw receipt, relevant Windows/AMD proof.

## Batch 277 / kicker — Previously omitted master gates XI

- [ ] **W277.01** [master:08.01] Discover SSM architecture in model metadata
- [ ] **W277.02** [master:08.02] Map input projection tensor shapes
- [ ] **W277.03** [master:08.03] Implement depthwise causal conv1d
- [ ] **W277.04** [master:09.01] Validate expert count and active-expert metadata
- [ ] **W277.05** [master:09.02] Compare router top-k indices
- [ ] **W277.06** [master:09.03] Verify expert weight quantization
- [ ] **W277.07** [master:10.01] Freeze CPU range-coder golden vectors
- [ ] **W277.08** [master:10.02] Validate Fenwick update arithmetic
- [ ] **W277.09** [master:10.03] Match Fenwick rescale threshold
- [ ] **W277.10** [master:11.01] Record exact physical GPU identities
- [ ] **W277.11** [master:11.02] Assign layers by available VRAM
- [ ] **W277.12** [master:11.03] Enforce per-device residency limits
- [ ] **W277.13** [master:12.01] Choose deterministic scalar baseline
- [ ] **W277.14** [master:12.02] Validate Q4_K unpacking
- [ ] **W277.15** [master:12.03] Validate Q6_K unpacking

Exit: exact-SHA source, executable test, raw receipt, relevant Windows/AMD proof.

## Batch 278 / kicker — GPU & native regression rechecks

- [ ] **W278.01** [master:13.01] Reset KV metadata on new request
- [ ] **W278.02** [master:13.02] Reject overflow at max position
- [ ] **W278.03** [master:13.03] Isolate concurrent session KV
- [ ] **W278.04** [master:14.01] Parse tokenizer metadata safely
- [ ] **W278.05** [master:14.02] Validate vocabulary size
- [ ] **W278.06** [master:14.03] Preserve architecture special tokens
- [ ] **W278.07** [master:15.01] Identify supported dense GPT model
- [ ] **W278.08** [master:15.02] Identify Llama/Qwen attention
- [ ] **W278.09** [master:15.03] Identify Nemotron hybrid blocks
- [ ] **W278.10** [master:16.01] Bind loopback server lifecycle
- [ ] **W278.11** [master:16.02] Implement model listing
- [ ] **W278.12** [master:16.03] Validate completion request JSON
- [ ] **W278.13** [master:17.01] Discover local provider endpoint
- [ ] **W278.14** [master:17.02] Validate model listing schema
- [ ] **W278.15** [master:17.03] Select provider model

Exit: exact-SHA source, executable test, raw receipt, relevant Windows/AMD proof.

## Batch 279 / kicker — IDE integration rechecks

- [ ] **W279.01** [master:18.01] Validate tool schema
- [ ] **W279.02** [master:18.02] Check tool permission policy
- [ ] **W279.03** [master:18.03] Bind authorized model endpoint
- [ ] **W279.04** [master:19.01] Launch debug adapter process
- [ ] **W279.05** [master:19.02] Attach when advertised
- [ ] **W279.06** [master:19.03] Set and clear breakpoints
- [ ] **W279.07** [master:20.01] Create native child process
- [ ] **W279.08** [master:20.02] Apply requested cwd
- [ ] **W279.09** [master:20.03] Inject environment block
- [ ] **W279.10** [master:21.01] Load HTTPS site
- [ ] **W279.11** [master:21.02] Handle certificate errors
- [ ] **W279.12** [master:21.03] Navigate forward/back
- [ ] **W279.13** [master:22.01] Capture fresh screen frame
- [ ] **W279.14** [master:22.02] Authenticate capture session
- [ ] **W279.15** [master:22.03] Enforce user action permissions

Exit: exact-SHA source, executable test, raw receipt, relevant Windows/AMD proof.

## Batch 280 / kicker — Release certification rechecks

- [ ] **W280.01** [master:23.01] Locate canonical Sunshine implementation
- [ ] **W280.02** [master:23.02] Identify build target
- [ ] **W280.03** [master:23.03] Link native IDE command
- [ ] **W280.04** [master:24.01] Version ROM format
- [ ] **W280.05** [master:24.02] Bind source model SHA
- [ ] **W280.06** [master:24.03] Enumerate stored tensors
- [ ] **W280.07** [master:25.01] Define supported emulated targets
- [ ] **W280.08** [master:25.02] Load canonical emulator implementation
- [ ] **W280.09** [master:25.03] Implement memory address model
- [ ] **W280.10** [master:26.01] Select GGUF path
- [ ] **W280.11** [master:26.02] Enumerate GGUF shards
- [ ] **W280.12** [master:26.03] Select REAP package
- [ ] **W280.13** [master:27.01] Resolve original tensor by model SHA
- [ ] **W280.14** [master:27.02] Validate patch type
- [ ] **W280.15** [master:27.03] Validate patch range

Exit: exact-SHA source, executable test, raw receipt, relevant Windows/AMD proof.

## Product-wide and non-subsystem release gates

The canonical 465-target ledger, separate Beaconism 48-gate exit matrix, and 36-subsystem/backend definition of done remain authoritative. Required areas: REAP/REAPSELF and entropy, Deep2 CPU/Vulkan/quantization/SSM/MoE/GQA/MLA/KV, Beaconism/Elastic residency/out-of-core, dual AMD, GGUF/ROM/emulator, original Win32 launcher/editor/LSP/Git/DAP/terminal/browser, agents/backends/Colibri/Ollama/MCP, ScreenPilot/Sunshine/TTS/STT, MASM, security, builds, CI, install, long-run perf and provenance. Never promote on checklists alone.
