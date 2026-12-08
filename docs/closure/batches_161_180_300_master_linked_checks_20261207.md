# Wave 19 — Batches 161–180: 10 primary + 10 kicker × 15 source-linked checks

Execution rotation of 300 existing canonical requirements, not 300 new bugs or completed implementations. The authoritative 465 unique targets remain the denominator. All entries unchecked; PROMOTE=0. Work first on direct REAPSELF / Deep2 / Beaconism / Original / Expanded IDE / Production deficiencies; after these, rotate 210 previously defined model, runtime, tooling and release targets.

## First 3/15 per principal ledger

| Ledger | Three source-bound requirements |
|---|---|
| REAPSELF package-only parity | W161.01 → 01.01: Prove package-only reconstruction with original GGUF absent; W161.02 → 01.02: Confirm RAW and ZERO codec byte parity; W161.03 → 01.03: Confirm CONSTANT and REPEAT codec byte parity |
| Deep2 CPU/Vulkan first-divergence | W162.01 → 02.01: Capture CPU reference prefill logits; W162.02 → 02.02: Capture native prefill logits; W162.03 → 02.03: Report first-divergent token/op |
| Beaconism BEA-01–48 | W163.01 → 03.01: Enforce generation-qualified admission/release; W163.02 → 03.02: Reject stale/double lease release; W163.03 → 03.03: Coalesce same-tensor concurrent acquisitions |
| Original architecture ROM/emulator | W164.01 → 04.01: Use actual immutable file-backed tensor bytes; W164.02 → 04.02: Enforce transactional patch publication; W164.03 → 04.03: Reconstruct base before patch reapply |
| Expanded Win32 IDE | W165.01 → 05.01: Preserve dirty-state across failed save; W165.02 → 05.02: Restore active tab selection on load failure; W165.03 → 05.03: Validate all tab identity boundaries |
| Production-release evidence | W166.01 → 06.01: Parse-check release verification scripts; W166.02 → 06.02: Reject certification without source SHA; W166.03 → 06.03: Verify receipt-to-source identity |

## Acceptance and integration policy

Every item requires implementation evidence and a reproducible test at exact source SHA plus original logs. Windows GUI and real Radeon AI PRO R9700/RX 7800 XT hardware evidence are required for related gates. The named label is a scheduling lane; the literal `[master:XX.YY]` and exact target description are authoritative. Do not infer that all items under a lane have that lane's topic; rotate by master ID.

## Batch 161 / primary — REAPSELF package-only parity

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

Pass only with implementation/test/log/receipt identity and hardware or interactive Windows acceptance where applicable.

## Batch 162 / primary — Deep2 CPU/Vulkan first-divergence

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

Pass only with implementation/test/log/receipt identity and hardware or interactive Windows acceptance where applicable.

## Batch 163 / primary — Beaconism BEA-01–48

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

Pass only with implementation/test/log/receipt identity and hardware or interactive Windows acceptance where applicable.

## Batch 164 / primary — Original architecture ROM/emulator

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

Pass only with implementation/test/log/receipt identity and hardware or interactive Windows acceptance where applicable.

## Batch 165 / primary — Expanded Win32 IDE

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

Pass only with implementation/test/log/receipt identity and hardware or interactive Windows acceptance where applicable.

## Batch 166 / primary — Production-release evidence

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

Pass only with implementation/test/log/receipt identity and hardware or interactive Windows acceptance where applicable.

## Batch 167 / primary — Native quantized kernels

- [ ] **W167.01** [master:31.15] Freeze signed production certificate
- [ ] **W167.02** [master:30.15] Block promotion on missing evidence
- [ ] **W167.03** [master:29.15] Publish config and security receipts
- [ ] **W167.04** [master:28.15] Publish TTS acceptance
- [ ] **W167.05** [master:27.15] Publish patch correctness receipt
- [ ] **W167.06** [master:26.15] Publish loader support matrix
- [ ] **W167.07** [master:25.15] Publish emulator certificate
- [ ] **W167.08** [master:24.15] Publish ROM certification
- [ ] **W167.09** [master:23.15] Publish Sunshine acceptance
- [ ] **W167.10** [master:22.15] Publish visual inference E2E receipt
- [ ] **W167.11** [master:21.15] Publish browser acceptance
- [ ] **W167.12** [master:20.15] Publish terminal acceptance
- [ ] **W167.13** [master:19.15] Publish DAP integration receipt
- [ ] **W167.14** [master:18.15] Publish agent reliability receipt
- [ ] **W167.15** [master:17.15] Publish Colibri E2E receipt

Pass only with implementation/test/log/receipt identity and hardware or interactive Windows acceptance where applicable.

## Batch 168 / primary — MoE expert and routing

- [ ] **W168.01** [master:16.15] Publish server compatibility receipt
- [ ] **W168.02** [master:15.15] Publish architecture support matrix
- [ ] **W168.03** [master:14.15] Publish tokenizer acceptance
- [ ] **W168.04** [master:13.15] Publish KV lifecycle receipt
- [ ] **W168.05** [master:12.15] Publish scalar reference hash
- [ ] **W168.06** [master:11.15] Issue dual-GPU acceptance receipt
- [ ] **W168.07** [master:10.15] Publish full-parity entropy receipt
- [ ] **W168.08** [master:09.15] Publish device-loss-free MoE receipt
- [ ] **W168.09** [master:08.15] Publish SSM GPU certificate
- [ ] **W168.10** [master:07.15] Publish Q4/Q6 GPU parity receipt
- [ ] **W168.11** [master:31.14] Verify source-bound all-green receipts
- [ ] **W168.12** [master:30.14] Perform clean checkout smoke
- [ ] **W168.13** [master:29.14] Validate dependency provenance
- [ ] **W168.14** [master:28.14] Test 100 repeated syntheses
- [ ] **W168.15** [master:27.14] Remove archived no-op patch symbols

Pass only with implementation/test/log/receipt identity and hardware or interactive Windows acceptance where applicable.

## Batch 169 / primary — SSM/Mamba recurrence

- [ ] **W169.01** [master:26.14] Recover from bad package
- [ ] **W169.02** [master:25.14] Test real representative workload
- [ ] **W169.03** [master:24.14] Test memory-bounded ROM decode
- [ ] **W169.04** [master:23.14] Package required components
- [ ] **W169.05** [master:22.14] Stress see-reason-act loop
- [ ] **W169.06** [master:21.14] Test repeated open/close
- [ ] **W169.07** [master:20.14] Stress repeated command execution
- [ ] **W169.08** [master:19.14] Clean stale debug resources
- [ ] **W169.09** [master:18.14] Benchmark cold and warm runs
- [ ] **W169.10** [master:17.14] Record provider fallback reason
- [ ] **W169.11** [master:16.14] Run sustained 100-client test
- [ ] **W169.12** [master:15.14] Record per-family limitations
- [ ] **W169.13** [master:14.14] Run long Unicode generation
- [ ] **W169.14** [master:13.14] Stress 1000 session reuses
- [ ] **W169.15** [master:12.14] Check CPU fallback ownership

Pass only with implementation/test/log/receipt identity and hardware or interactive Windows acceptance where applicable.

## Batch 170 / primary — Attention/GQA/MLA and KV

- [ ] **W170.01** [master:11.14] Measure transfer overhead
- [ ] **W170.02** [master:10.14] Verify GPU lease handoff
- [ ] **W170.03** [master:09.14] Run 1K-token MoE endurance
- [ ] **W170.04** [master:08.14] Measure SSM throughput
- [ ] **W170.05** [master:07.14] Benchmark warm/cold GPU decode
- [ ] **W170.06** [master:31.13] Run cancellation/device-loss storm
- [ ] **W170.07** [master:30.13] Generate artifact SHA-256 manifest
- [ ] **W170.08** [master:29.13] Detect embedded secrets
- [ ] **W170.09** [master:28.13] Expose agent tool safely
- [ ] **W170.10** [master:27.13] Exercise concurrent patch attempts
- [ ] **W170.11** [master:26.13] Handle clean unload
- [ ] **W170.12** [master:25.13] Handle unsupported target explicitly
- [ ] **W170.13** [master:24.13] Prove exact reconstruction where promised
- [ ] **W170.14** [master:23.13] Test Windows runtime lifecycle
- [ ] **W170.15** [master:22.13] Cancel in-progress action

Pass only with implementation/test/log/receipt identity and hardware or interactive Windows acceptance where applicable.

## Batch 171 / kicker — Dual-AMD placement

- [ ] **W171.01** [master:21.13] Observe WebView dependency packaging
- [ ] **W171.02** [master:20.13] Reopen terminal session
- [ ] **W171.03** [master:19.13] Restart debug session
- [ ] **W171.04** [master:18.13] Test repeated tool-failure recovery
- [ ] **W171.05** [master:17.13] Integrate agent execution
- [ ] **W171.06** [master:16.13] Handle request timeouts
- [ ] **W171.07** [master:15.13] Compare Vulkan logits
- [ ] **W171.08** [master:14.13] Test troublesome model templates
- [ ] **W171.09** [master:13.13] Compare GPU/CPU cache parity
- [ ] **W171.10** [master:12.13] Detect nonfinite logits
- [ ] **W171.11** [master:11.13] Measure dual-GPU throughput
- [ ] **W171.12** [master:10.13] Reduce decoded host staging
- [ ] **W171.13** [master:09.13] Compare original/reduced coherent generation
- [ ] **W171.14** [master:08.13] Test cancellation mid-scan
- [ ] **W171.15** [master:07.13] Test async fence completion

Pass only with implementation/test/log/receipt identity and hardware or interactive Windows acceptance where applicable.

## Batch 172 / kicker — GPU entropy and zero-copy

- [ ] **W172.01** [master:31.12] Run dual-GPU endurance
- [ ] **W172.02** [master:30.12] Build portable artifact
- [ ] **W172.03** [master:29.12] Reject tampered encrypted package
- [ ] **W172.04** [master:28.12] Expose IDE UI control
- [ ] **W172.05** [master:27.12] Reject stale model identity
- [ ] **W172.06** [master:26.12] Support cancellation
- [ ] **W172.07** [master:25.12] Integrate ROM model loader
- [ ] **W172.08** [master:24.12] Support format migration
- [ ] **W172.09** [master:23.12] Handle encoder failure
- [ ] **W172.10** [master:22.12] Validate keyboard action policy
- [ ] **W172.11** [master:21.12] Invoke browser agent tool
- [ ] **W172.12** [master:20.12] Select shell profile
- [ ] **W172.13** [master:19.12] Propagate target exit status
- [ ] **W172.14** [master:18.12] Support browser and debugger tools
- [ ] **W172.15** [master:17.12] Expose provider health to UI

Pass only with implementation/test/log/receipt identity and hardware or interactive Windows acceptance where applicable.

## Batch 173 / kicker — Elastic/out-of-core residency

- [ ] **W173.01** [master:16.12] Validate tool-call responses
- [ ] **W173.02** [master:15.12] Compare CPU logits
- [ ] **W173.03** [master:14.12] Compare reference token IDs
- [ ] **W173.04** [master:13.12] Test 100K-token metadata bounds
- [ ] **W173.05** [master:12.12] Measure thread scaling
- [ ] **W173.06** [master:11.12] Run concurrent agent decode
- [ ] **W173.07** [master:10.12] Prohibit silent CPU fallback in certified path
- [ ] **W173.08** [master:09.12] Test 24/128 expert reduction semantics
- [ ] **W173.09** [master:08.12] Test two concurrent SSM sessions
- [ ] **W173.10** [master:07.12] Test descriptor lifetime across dispatch
- [ ] **W173.11** [master:31.11] Run RX7800XT-only endurance
- [ ] **W173.12** [master:30.11] Inventory runtime dependencies
- [ ] **W173.13** [master:29.11] Verify key lifecycle
- [ ] **W173.14** [master:28.11] Release audio buffers
- [ ] **W173.15** [master:27.11] Coordinate active requests

Pass only with implementation/test/log/receipt identity and hardware or interactive Windows acceptance where applicable.

## Batch 174 / kicker — Original launcher restoration

- [ ] **W174.01** [master:26.11] Report progress
- [ ] **W174.02** [master:25.11] Connect IDE view
- [ ] **W174.03** [master:24.11] Connect Deep2 runtime
- [ ] **W174.04** [master:23.11] Handle display resolution change
- [ ] **W174.05** [master:22.11] Validate mouse coordinates
- [ ] **W174.06** [master:21.11] Isolate browser sessions
- [ ] **W174.07** [master:20.11] Resize terminal viewport
- [ ] **W174.08** [master:19.11] Capture debugger stdout/stderr
- [ ] **W174.09** [master:18.11] Support workspace file operations
- [ ] **W174.10** [master:17.11] Prevent duplicate emitted tokens
- [ ] **W174.11** [master:16.11] Enforce authentication on exposed ports
- [ ] **W174.12** [master:15.11] Load known reference prompts
- [ ] **W174.13** [master:14.11] Verify server/client stream agreement
- [ ] **W174.14** [master:13.11] Verify dual-GPU KV owner
- [ ] **W174.15** [master:12.11] Verify tokenizer encode/decode

Pass only with implementation/test/log/receipt identity and hardware or interactive Windows acceptance where applicable.

## Batch 175 / kicker — Editor, terminal and DAP

- [ ] **W175.01** [master:11.11] Verify single-GPU fallback quality
- [ ] **W175.02** [master:10.11] Investigate historical 563/566 failures
- [ ] **W175.03** [master:09.11] Recompute state after fallback
- [ ] **W175.04** [master:08.11] Compare CPU and GPU SSM outputs
- [ ] **W175.05** [master:07.11] Validate accumulator precision
- [ ] **W175.06** [master:31.10] Run R9700-only endurance
- [ ] **W175.07** [master:30.10] Exclude archived reference objects
- [ ] **W175.08** [master:29.10] Verify nonce uniqueness
- [ ] **W175.09** [master:28.10] Recover after TTS failure
- [ ] **W175.10** [master:27.10] Invalidate GPU residency
- [ ] **W175.11** [master:26.10] Request residency admission
- [ ] **W175.12** [master:25.10] Connect DAP debugger
- [ ] **W175.13** [master:24.10] Connect REAPSELF records
- [ ] **W175.14** [master:23.10] Handle reconnect
- [ ] **W175.15** [master:22.10] Plan bounded actions

Pass only with implementation/test/log/receipt identity and hardware or interactive Windows acceptance where applicable.

## Batch 176 / kicker — Agents/providers/MCP

- [ ] **W176.01** [master:21.10] Dispose navigation callbacks
- [ ] **W176.02** [master:20.10] Terminate orphan child
- [ ] **W176.03** [master:19.10] Inspect variables and threads
- [ ] **W176.04** [master:18.10] Prevent stale result reuse
- [ ] **W176.05** [master:17.10] Enforce timeout
- [ ] **W176.06** [master:16.10] Provide model load/unload feedback
- [ ] **W176.07** [master:15.10] Reject unsupported metadata explicitly
- [ ] **W176.08** [master:14.10] Prevent duplicate streamed bytes
- [ ] **W176.09** [master:13.10] Verify truncated-context policy
- [ ] **W176.10** [master:12.10] Verify entropy decode reference
- [ ] **W176.11** [master:11.10] Rebalance after device loss
- [ ] **W176.12** [master:10.10] Compare all entropy blocks to CPU
- [ ] **W176.13** [master:09.10] Free stale command buffers
- [ ] **W176.14** [master:08.10] Synchronize SSM buffers with KV path
- [ ] **W176.15** [master:07.10] Isolate first divergent reduction op

Pass only with implementation/test/log/receipt identity and hardware or interactive Windows acceptance where applicable.

## Batch 177 / kicker — ScreenPilot/Sunshine/audio

- [ ] **W177.01** [master:31.09] Measure reconstruction throughput
- [ ] **W177.02** [master:30.09] Replace production placeholders
- [ ] **W177.03** [master:29.09] Inventory Carmilla cipher algorithm
- [ ] **W177.04** [master:28.09] Handle lost output device
- [ ] **W177.05** [master:27.09] Invalidate CPU cache
- [ ] **W177.06** [master:26.09] Choose CPU/Vulkan backend
- [ ] **W177.07** [master:25.09] Expose step/run/pause API
- [ ] **W177.08** [master:24.09] Map ROM architecture
- [ ] **W177.09** [master:23.09] Authenticate sessions
- [ ] **W177.10** [master:22.09] Generate structured observation
- [ ] **W177.11** [master:21.09] Handle offline mode
- [ ] **W177.12** [master:20.09] Cancel active command
- [ ] **W177.13** [master:19.09] Inspect stack frames
- [ ] **W177.14** [master:18.09] Cancel spawned commands
- [ ] **W177.15** [master:17.09] Reconnect after transport loss

Pass only with implementation/test/log/receipt identity and hardware or interactive Windows acceptance where applicable.

## Batch 178 / kicker — Security and native toolchain

- [ ] **W178.01** [master:16.09] Bound worker threads
- [ ] **W178.02** [master:15.09] Validate FFN dimensions
- [ ] **W178.03** [master:14.09] Apply EOS and stop sequences
- [ ] **W178.04** [master:13.09] Handle unload/reload cleanup
- [ ] **W178.05** [master:12.09] Verify SSM state updates
- [ ] **W178.06** [master:11.09] Test device-specific quarantine
- [ ] **W178.07** [master:10.09] Handle GPU decoder cancellation
- [ ] **W178.08** [master:09.09] Quarantine only failing GPU
- [ ] **W178.09** [master:08.09] Support token-by-token decode
- [ ] **W178.10** [master:07.09] Test 5632-to-32000 lm_head geometry
- [ ] **W178.11** [master:31.08] Measure cache hit ratio
- [ ] **W178.12** [master:30.08] Identify reachable no-op stubs
- [ ] **W178.13** [master:29.08] Migrate old configuration
- [ ] **W178.14** [master:28.08] Reject empty text
- [ ] **W178.15** [master:27.08] Avoid patch ordering drift

Pass only with implementation/test/log/receipt identity and hardware or interactive Windows acceptance where applicable.

## Batch 179 / kicker — Performance and soak

- [ ] **W179.01** [master:26.08] Determine architecture
- [ ] **W179.02** [master:25.08] Test deterministic execution
- [ ] **W179.03** [master:24.08] Support stream-only ROM loader
- [ ] **W179.04** [master:23.08] Constrain network exposure
- [ ] **W179.05** [master:22.08] Connect actual vision model
- [ ] **W179.06** [master:21.08] Cancel navigation
- [ ] **W179.07** [master:20.08] Support Unicode output
- [ ] **W179.08** [master:19.08] Pause and continue
- [ ] **W179.09** [master:18.08] Apply tool-call timeout
- [ ] **W179.10** [master:17.08] Cancel in-flight request
- [ ] **W179.11** [master:16.08] Reject oversized payloads
- [ ] **W179.12** [master:15.08] Validate layer index bounds
- [ ] **W179.13** [master:14.08] Handle cancellation mid-codepoint
- [ ] **W179.14** [master:13.08] Handle cancellation cleanup
- [ ] **W179.15** [master:12.08] Verify MoE router and expert GEMV

Pass only with implementation/test/log/receipt identity and hardware or interactive Windows acceptance where applicable.

## Batch 180 / kicker — Independent release acceptance

- [ ] **W180.01** [master:11.08] Test draft/target split
- [ ] **W180.02** [master:10.08] Reject truncated block transfer
- [ ] **W180.03** [master:09.08] Recover from injected device loss
- [ ] **W180.04** [master:08.08] Support chunked prefill
- [ ] **W180.05** [master:07.08] Reject zero-size dispatch
- [ ] **W180.06** [master:31.07] Record GPU submissions per token
- [ ] **W180.07** [master:30.07] Enumerate linked native symbols
- [ ] **W180.08** [master:29.07] Validate server endpoints
- [ ] **W180.09** [master:28.07] Cancel synthesis
- [ ] **W180.10** [master:27.07] Reconstruct immutable base
- [ ] **W180.11** [master:26.07] Validate tokenizer compatibility
- [ ] **W180.12** [master:25.07] Validate resource bounds
- [ ] **W180.13** [master:24.07] Reject corrupt ROM input
- [ ] **W180.14** [master:23.07] Validate input routing
- [ ] **W180.15** [master:22.07] Support multi-monitor coordinates

Pass only with implementation/test/log/receipt identity and hardware or interactive Windows acceptance where applicable.

## Complete dependency gates

References: `docs/closure/31_batch_465_target_ledger_20261207.md`, `docs/closure/complete_ide_subsystem_and_backend_exit_matrix_20261207.md` (BEA-01–BEA-48), and `docs/closure/36_subsystem_backend_definition_of_done_20261207.md`. Every shipped subsystem, backend and release surface remains in scope: REAP, REAPSELF, Deep2, Beaconism/Elastic, CPU/AMD Vulkan/multi-GPU, MoE/SSM/attention/KV, GGUF, ROM/emulator, original launcher, Win32 editor/LSP/Git/DAP/terminal/browser, agents/providers/MCP, ScreenPilot/Sunshine/audio, native MASM/build, security, CI, installer, performance.

Blockers: concurrent Deep2 PR reconciliation, first-divergent-logit parity, genuine Windows GUI launch/teardown, REAPSELF GPU entropy/semantics, Beaconism 48-gate physical lifetime stress, SSM/MoE, clean distribution. This ledger is not a PASS receipt.
