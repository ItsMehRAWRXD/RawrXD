# Wave 17 — B121–140, 300 master-linked acceptance checks

Not 300 newly completed features. First six batches cover 90 core entries; next eleven cover 165 canonical requirements not scheduled in Wave 16; final three recheck 45 previously scheduled items. Master remains 465 unique requirements. PROMOTE=0.

## First 3/15 per six ledgers

| Ledger | Priority master IDs |
|---|---|
| REAPSELF | W121.01 → 01.01: Prove package-only reconstruction with original GGUF absent; W121.02 → 01.02: Confirm RAW and ZERO codec byte parity; W121.03 → 01.03: Confirm CONSTANT and REPEAT codec byte parity |
| Deep2 | W122.01 → 02.01: Capture CPU reference prefill logits; W122.02 → 02.02: Capture native prefill logits; W122.03 → 02.03: Report first-divergent token/op |
| Beaconism | W123.01 → 03.01: Enforce generation-qualified admission/release; W123.02 → 03.02: Reject stale/double lease release; W123.03 → 03.03: Coalesce same-tensor concurrent acquisitions |
| Original architecture | W124.01 → 04.01: Use actual immutable file-backed tensor bytes; W124.02 → 04.02: Enforce transactional patch publication; W124.03 → 04.03: Reconstruct base before patch reapply |
| Expanded IDE | W125.01 → 05.01: Preserve dirty-state across failed save; W125.02 → 05.02: Restore active tab selection on load failure; W125.03 → 05.03: Validate all tab identity boundaries |
| Production release | W126.01 → 06.01: Parse-check release verification scripts; W126.02 → 06.02: Reject certification without source SHA; W126.03 → 06.03: Verify receipt-to-source identity |

## Batch 121 / primary — REAPSELF

- [ ] **W121.01** [master:01.01] Prove package-only reconstruction with original GGUF absent
- [ ] **W121.02** [master:01.02] Confirm RAW and ZERO codec byte parity
- [ ] **W121.03** [master:01.03] Confirm CONSTANT and REPEAT codec byte parity
- [ ] **W121.04** [master:01.04] Confirm DICTIONARY reference bounds
- [ ] **W121.05** [master:01.05] Confirm BITPACK and DELTA parity
- [ ] **W121.06** [master:01.06] Confirm RLE and LZ parity
- [ ] **W121.07** [master:01.07] Prove range-entropy decoder exactness
- [ ] **W121.08** [master:01.08] Verify GPU Fenwick decoder against CPU on every record
- [ ] **W121.09** [master:01.09] Reject corrupt record before output publication
- [ ] **W121.10** [master:01.10] Bound transient scratch workspace
- [ ] **W121.11** [master:01.11] Enforce host-only Beaconism admission in memoryless mode
- [ ] **W121.12** [master:01.12] Release generation-qualified reservations on every exit
- [ ] **W121.13** [master:01.13] Verify package identity and L2 checksums
- [ ] **W121.14** [master:01.14] Connect device-resident reconstruction to consumers
- [ ] **W121.15** [master:01.15] Produce reproducible standalone REAPSELF certificate

Exit: source SHA, named tests, raw logs, Windows GUI and/or dual AMD hardware evidence as required. Never claim PASS from a draft checklist.

## Batch 122 / primary — Deep2

- [ ] **W122.01** [master:02.01] Capture CPU reference prefill logits
- [ ] **W122.02** [master:02.02] Capture native prefill logits
- [ ] **W122.03** [master:02.03] Report first-divergent token/op
- [ ] **W122.04** [master:02.04] Verify Q4_K lm_head GEMV parity
- [ ] **W122.05** [master:02.05] Verify Q6_K dequant/GEMV parity
- [ ] **W122.06** [master:02.06] Verify MXFP4 router/expert parity
- [ ] **W122.07** [master:02.07] Complete SSM causal convolution
- [ ] **W122.08** [master:02.08] Complete SSM recurrent update
- [ ] **W122.09** [master:02.09] Complete gated attention parity
- [ ] **W122.10** [master:02.10] Enable safe native Vulkan MoE routing
- [ ] **W122.11** [master:02.11] Prove persistent KV read/write ownership
- [ ] **W122.12** [master:02.12] Verify multistep prefill-to-decode parity
- [ ] **W122.13** [master:02.13] Sustain dual-GPU decoding without fallback
- [ ] **W122.14** [master:02.14] Measure decode TPS and memory at fixed SHA
- [ ] **W122.15** [master:02.15] Issue R19/R20 native runtime acceptance receipts

Exit: source SHA, named tests, raw logs, Windows GUI and/or dual AMD hardware evidence as required. Never claim PASS from a draft checklist.

## Batch 123 / primary — Beaconism

- [ ] **W123.01** [master:03.01] Enforce generation-qualified admission/release
- [ ] **W123.02** [master:03.02] Reject stale/double lease release
- [ ] **W123.03** [master:03.03] Coalesce same-tensor concurrent acquisitions
- [ ] **W123.04** [master:03.04] Preserve pinned residency through eviction
- [ ] **W123.05** [master:03.05] Bound prefetch queue and cancellation
- [ ] **W123.06** [master:03.06] Drain shutdown futures before destruction
- [ ] **W123.07** [master:03.07] Verify reentrant observer callbacks
- [ ] **W123.08** [master:03.08] Account RAM alignment and mapped bytes
- [ ] **W123.09** [master:03.09] Account external GPU reservations
- [ ] **W123.10** [master:03.10] Reject device-unsafe placement after quarantine
- [ ] **W123.11** [master:03.11] Recover only drained device generations
- [ ] **W123.12** [master:03.12] Track cross-GPU ownership and transfers
- [ ] **W123.13** [master:03.13] Prove no memoryless host-to-GPU spill
- [ ] **W123.14** [master:03.14] Stress concurrent session acquire/release
- [ ] **W123.15** [master:03.15] Certify live R9700/RX7800XT memory bounds

Exit: source SHA, named tests, raw logs, Windows GUI and/or dual AMD hardware evidence as required. Never claim PASS from a draft checklist.

## Batch 124 / primary — Original architecture

- [ ] **W124.01** [master:04.01] Use actual immutable file-backed tensor bytes
- [ ] **W124.02** [master:04.02] Enforce transactional patch publication
- [ ] **W124.03** [master:04.03] Reconstruct base before patch reapply
- [ ] **W124.04** [master:04.04] Check patch toggle and removal rollback
- [ ] **W124.05** [master:04.05] Bound base-plus-patch-plus-staging memory
- [ ] **W124.06** [master:04.06] Resolve real native backend entrypoints
- [ ] **W124.07** [master:04.07] Exclude archived linker stubs
- [ ] **W124.08** [master:04.08] Validate model architecture metadata
- [ ] **W124.09** [master:04.09] Connect canonical REAP ROM loader
- [ ] **W124.10** [master:04.10] Connect native emulator execution
- [ ] **W124.11** [master:04.11] Verify MASM symbol ownership
- [ ] **W124.12** [master:04.12] Connect GPU tensor consumption
- [ ] **W124.13** [master:04.13] Verify CPU/GPU architecture parity
- [ ] **W124.14** [master:04.14] Test source-independent runtime reload
- [ ] **W124.15** [master:04.15] Produce original architecture runtime certificate

Exit: source SHA, named tests, raw logs, Windows GUI and/or dual AMD hardware evidence as required. Never claim PASS from a draft checklist.

## Batch 125 / primary — Expanded IDE

- [ ] **W125.01** [master:05.01] Preserve dirty-state across failed save
- [ ] **W125.02** [master:05.02] Restore active tab selection on load failure
- [ ] **W125.03** [master:05.03] Validate all tab identity boundaries
- [ ] **W125.04** [master:05.04] Recover UTF-8 and unsaved document sessions
- [ ] **W125.05** [master:05.05] Test canonical GUI launcher from clean checkout
- [ ] **W125.06** [master:05.06] Run Win32 terminal lifecycle smoke
- [ ] **W125.07** [master:05.07] Run DAP launch/step/stop smoke
- [ ] **W125.08** [master:05.08] Verify browser HTTPS and DOM
- [ ] **W125.09** [master:05.09] Verify workspace indexing and file search
- [ ] **W125.10** [master:05.10] Verify model selector and backend discovery
- [ ] **W125.11** [master:05.11] Verify agent tool permissions and cancellation
- [ ] **W125.12** [master:05.12] Connect Sunshine lifecycle to IDE
- [ ] **W125.13** [master:05.13] Connect ScreenPilot vision inference
- [ ] **W125.14** [master:05.14] Run repeated IDE cold-start and shutdown
- [ ] **W125.15** [master:05.15] Certify editor+AI+agent E2E workflow

Exit: source SHA, named tests, raw logs, Windows GUI and/or dual AMD hardware evidence as required. Never claim PASS from a draft checklist.

## Batch 126 / primary — Production release

- [ ] **W126.01** [master:06.01] Parse-check release verification scripts
- [ ] **W126.02** [master:06.02] Reject certification without source SHA
- [ ] **W126.03** [master:06.03] Verify receipt-to-source identity
- [ ] **W126.04** [master:06.04] Check artifact length, checksum and mutation
- [ ] **W126.05** [master:06.05] Preserve failed-job logs
- [ ] **W126.06** [master:06.06] Generate CTest JUnit artifacts
- [ ] **W126.07** [master:06.07] Build Win32 native Release cleanly
- [ ] **W126.08** [master:06.08] Build Linux reference closure targets
- [ ] **W126.09** [master:06.09] Detect unresolved symbols and no-op stubs
- [ ] **W126.10** [master:06.10] Build independently reproducible package
- [ ] **W126.11** [master:06.11] Inventory shipping binary dependencies
- [ ] **W126.12** [master:06.12] Capture dual-GPU hardware receipts
- [ ] **W126.13** [master:06.13] Perform clean-machine installer smoke
- [ ] **W126.14** [master:06.14] Freeze signed release manifest and hashes
- [ ] **W126.15** [master:06.15] Publish only after all mandatory gates PASS

Exit: source SHA, named tests, raw logs, Windows GUI and/or dual AMD hardware evidence as required. Never claim PASS from a draft checklist.

## Batch 127 / primary — Unscheduled master A

- [ ] **W127.01** [master:17.09] Reconnect after transport loss
- [ ] **W127.02** [master:18.09] Cancel spawned commands
- [ ] **W127.03** [master:19.09] Inspect stack frames
- [ ] **W127.04** [master:20.09] Cancel active command
- [ ] **W127.05** [master:21.09] Handle offline mode
- [ ] **W127.06** [master:22.09] Generate structured observation
- [ ] **W127.07** [master:23.09] Authenticate sessions
- [ ] **W127.08** [master:24.09] Map ROM architecture
- [ ] **W127.09** [master:25.09] Expose step/run/pause API
- [ ] **W127.10** [master:26.09] Choose CPU/Vulkan backend
- [ ] **W127.11** [master:27.09] Invalidate CPU cache
- [ ] **W127.12** [master:28.09] Handle lost output device
- [ ] **W127.13** [master:29.09] Inventory Carmilla cipher algorithm
- [ ] **W127.14** [master:30.09] Replace production placeholders
- [ ] **W127.15** [master:31.09] Measure reconstruction throughput

Exit: source SHA, named tests, raw logs, Windows GUI and/or dual AMD hardware evidence as required. Never claim PASS from a draft checklist.

## Batch 128 / primary — Unscheduled master B

- [ ] **W128.01** [master:07.10] Isolate first divergent reduction op
- [ ] **W128.02** [master:08.10] Synchronize SSM buffers with KV path
- [ ] **W128.03** [master:09.10] Free stale command buffers
- [ ] **W128.04** [master:10.10] Compare all entropy blocks to CPU
- [ ] **W128.05** [master:11.10] Rebalance after device loss
- [ ] **W128.06** [master:12.10] Verify entropy decode reference
- [ ] **W128.07** [master:13.10] Verify truncated-context policy
- [ ] **W128.08** [master:14.10] Prevent duplicate streamed bytes
- [ ] **W128.09** [master:15.10] Reject unsupported metadata explicitly
- [ ] **W128.10** [master:16.10] Provide model load/unload feedback
- [ ] **W128.11** [master:17.10] Enforce timeout
- [ ] **W128.12** [master:18.10] Prevent stale result reuse
- [ ] **W128.13** [master:19.10] Inspect variables and threads
- [ ] **W128.14** [master:20.10] Terminate orphan child
- [ ] **W128.15** [master:21.10] Dispose navigation callbacks

Exit: source SHA, named tests, raw logs, Windows GUI and/or dual AMD hardware evidence as required. Never claim PASS from a draft checklist.

## Batch 129 / primary — Unscheduled master C

- [ ] **W129.01** [master:22.10] Plan bounded actions
- [ ] **W129.02** [master:23.10] Handle reconnect
- [ ] **W129.03** [master:24.10] Connect REAPSELF records
- [ ] **W129.04** [master:25.10] Connect DAP debugger
- [ ] **W129.05** [master:26.10] Request residency admission
- [ ] **W129.06** [master:27.10] Invalidate GPU residency
- [ ] **W129.07** [master:28.10] Recover after TTS failure
- [ ] **W129.08** [master:29.10] Verify nonce uniqueness
- [ ] **W129.09** [master:30.10] Exclude archived reference objects
- [ ] **W129.10** [master:31.10] Run R9700-only endurance
- [ ] **W129.11** [master:07.11] Validate accumulator precision
- [ ] **W129.12** [master:08.11] Compare CPU and GPU SSM outputs
- [ ] **W129.13** [master:09.11] Recompute state after fallback
- [ ] **W129.14** [master:10.11] Investigate historical 563/566 failures
- [ ] **W129.15** [master:11.11] Verify single-GPU fallback quality

Exit: source SHA, named tests, raw logs, Windows GUI and/or dual AMD hardware evidence as required. Never claim PASS from a draft checklist.

## Batch 130 / primary — Unscheduled master D

- [ ] **W130.01** [master:12.11] Verify tokenizer encode/decode
- [ ] **W130.02** [master:13.11] Verify dual-GPU KV owner
- [ ] **W130.03** [master:14.11] Verify server/client stream agreement
- [ ] **W130.04** [master:15.11] Load known reference prompts
- [ ] **W130.05** [master:16.11] Enforce authentication on exposed ports
- [ ] **W130.06** [master:17.11] Prevent duplicate emitted tokens
- [ ] **W130.07** [master:18.11] Support workspace file operations
- [ ] **W130.08** [master:19.11] Capture debugger stdout/stderr
- [ ] **W130.09** [master:20.11] Resize terminal viewport
- [ ] **W130.10** [master:21.11] Isolate browser sessions
- [ ] **W130.11** [master:22.11] Validate mouse coordinates
- [ ] **W130.12** [master:23.11] Handle display resolution change
- [ ] **W130.13** [master:24.11] Connect Deep2 runtime
- [ ] **W130.14** [master:25.11] Connect IDE view
- [ ] **W130.15** [master:26.11] Report progress

Exit: source SHA, named tests, raw logs, Windows GUI and/or dual AMD hardware evidence as required. Never claim PASS from a draft checklist.

## Batch 131 / kicker — Unscheduled master E

- [ ] **W131.01** [master:27.11] Coordinate active requests
- [ ] **W131.02** [master:28.11] Release audio buffers
- [ ] **W131.03** [master:29.11] Verify key lifecycle
- [ ] **W131.04** [master:30.11] Inventory runtime dependencies
- [ ] **W131.05** [master:31.11] Run RX7800XT-only endurance
- [ ] **W131.06** [master:07.12] Test descriptor lifetime across dispatch
- [ ] **W131.07** [master:08.12] Test two concurrent SSM sessions
- [ ] **W131.08** [master:09.12] Test 24/128 expert reduction semantics
- [ ] **W131.09** [master:10.12] Prohibit silent CPU fallback in certified path
- [ ] **W131.10** [master:11.12] Run concurrent agent decode
- [ ] **W131.11** [master:12.12] Measure thread scaling
- [ ] **W131.12** [master:13.12] Test 100K-token metadata bounds
- [ ] **W131.13** [master:14.12] Compare reference token IDs
- [ ] **W131.14** [master:15.12] Compare CPU logits
- [ ] **W131.15** [master:16.12] Validate tool-call responses

Exit: source SHA, named tests, raw logs, Windows GUI and/or dual AMD hardware evidence as required. Never claim PASS from a draft checklist.

## Batch 132 / kicker — Unscheduled master F

- [ ] **W132.01** [master:17.12] Expose provider health to UI
- [ ] **W132.02** [master:18.12] Support browser and debugger tools
- [ ] **W132.03** [master:19.12] Propagate target exit status
- [ ] **W132.04** [master:20.12] Select shell profile
- [ ] **W132.05** [master:21.12] Invoke browser agent tool
- [ ] **W132.06** [master:22.12] Validate keyboard action policy
- [ ] **W132.07** [master:23.12] Handle encoder failure
- [ ] **W132.08** [master:24.12] Support format migration
- [ ] **W132.09** [master:25.12] Integrate ROM model loader
- [ ] **W132.10** [master:26.12] Support cancellation
- [ ] **W132.11** [master:27.12] Reject stale model identity
- [ ] **W132.12** [master:28.12] Expose IDE UI control
- [ ] **W132.13** [master:29.12] Reject tampered encrypted package
- [ ] **W132.14** [master:30.12] Build portable artifact
- [ ] **W132.15** [master:31.12] Run dual-GPU endurance

Exit: source SHA, named tests, raw logs, Windows GUI and/or dual AMD hardware evidence as required. Never claim PASS from a draft checklist.

## Batch 133 / kicker — Unscheduled master G

- [ ] **W133.01** [master:07.13] Test async fence completion
- [ ] **W133.02** [master:08.13] Test cancellation mid-scan
- [ ] **W133.03** [master:09.13] Compare original/reduced coherent generation
- [ ] **W133.04** [master:10.13] Reduce decoded host staging
- [ ] **W133.05** [master:11.13] Measure dual-GPU throughput
- [ ] **W133.06** [master:12.13] Detect nonfinite logits
- [ ] **W133.07** [master:13.13] Compare GPU/CPU cache parity
- [ ] **W133.08** [master:14.13] Test troublesome model templates
- [ ] **W133.09** [master:15.13] Compare Vulkan logits
- [ ] **W133.10** [master:16.13] Handle request timeouts
- [ ] **W133.11** [master:17.13] Integrate agent execution
- [ ] **W133.12** [master:18.13] Test repeated tool-failure recovery
- [ ] **W133.13** [master:19.13] Restart debug session
- [ ] **W133.14** [master:20.13] Reopen terminal session
- [ ] **W133.15** [master:21.13] Observe WebView dependency packaging

Exit: source SHA, named tests, raw logs, Windows GUI and/or dual AMD hardware evidence as required. Never claim PASS from a draft checklist.

## Batch 134 / kicker — Unscheduled master H

- [ ] **W134.01** [master:22.13] Cancel in-progress action
- [ ] **W134.02** [master:23.13] Test Windows runtime lifecycle
- [ ] **W134.03** [master:24.13] Prove exact reconstruction where promised
- [ ] **W134.04** [master:25.13] Handle unsupported target explicitly
- [ ] **W134.05** [master:26.13] Handle clean unload
- [ ] **W134.06** [master:27.13] Exercise concurrent patch attempts
- [ ] **W134.07** [master:28.13] Expose agent tool safely
- [ ] **W134.08** [master:29.13] Detect embedded secrets
- [ ] **W134.09** [master:30.13] Generate artifact SHA-256 manifest
- [ ] **W134.10** [master:31.13] Run cancellation/device-loss storm
- [ ] **W134.11** [master:07.14] Benchmark warm/cold GPU decode
- [ ] **W134.12** [master:08.14] Measure SSM throughput
- [ ] **W134.13** [master:09.14] Run 1K-token MoE endurance
- [ ] **W134.14** [master:10.14] Verify GPU lease handoff
- [ ] **W134.15** [master:11.14] Measure transfer overhead

Exit: source SHA, named tests, raw logs, Windows GUI and/or dual AMD hardware evidence as required. Never claim PASS from a draft checklist.

## Batch 135 / kicker — Unscheduled master I

- [ ] **W135.01** [master:12.14] Check CPU fallback ownership
- [ ] **W135.02** [master:13.14] Stress 1000 session reuses
- [ ] **W135.03** [master:14.14] Run long Unicode generation
- [ ] **W135.04** [master:15.14] Record per-family limitations
- [ ] **W135.05** [master:16.14] Run sustained 100-client test
- [ ] **W135.06** [master:17.14] Record provider fallback reason
- [ ] **W135.07** [master:18.14] Benchmark cold and warm runs
- [ ] **W135.08** [master:19.14] Clean stale debug resources
- [ ] **W135.09** [master:20.14] Stress repeated command execution
- [ ] **W135.10** [master:21.14] Test repeated open/close
- [ ] **W135.11** [master:22.14] Stress see-reason-act loop
- [ ] **W135.12** [master:23.14] Package required components
- [ ] **W135.13** [master:24.14] Test memory-bounded ROM decode
- [ ] **W135.14** [master:25.14] Test real representative workload
- [ ] **W135.15** [master:26.14] Recover from bad package

Exit: source SHA, named tests, raw logs, Windows GUI and/or dual AMD hardware evidence as required. Never claim PASS from a draft checklist.

## Batch 136 / kicker — Unscheduled master J

- [ ] **W136.01** [master:27.14] Remove archived no-op patch symbols
- [ ] **W136.02** [master:28.14] Test 100 repeated syntheses
- [ ] **W136.03** [master:29.14] Validate dependency provenance
- [ ] **W136.04** [master:30.14] Perform clean checkout smoke
- [ ] **W136.05** [master:31.14] Verify source-bound all-green receipts
- [ ] **W136.06** [master:07.15] Publish Q4/Q6 GPU parity receipt
- [ ] **W136.07** [master:08.15] Publish SSM GPU certificate
- [ ] **W136.08** [master:09.15] Publish device-loss-free MoE receipt
- [ ] **W136.09** [master:10.15] Publish full-parity entropy receipt
- [ ] **W136.10** [master:11.15] Issue dual-GPU acceptance receipt
- [ ] **W136.11** [master:12.15] Publish scalar reference hash
- [ ] **W136.12** [master:13.15] Publish KV lifecycle receipt
- [ ] **W136.13** [master:14.15] Publish tokenizer acceptance
- [ ] **W136.14** [master:15.15] Publish architecture support matrix
- [ ] **W136.15** [master:16.15] Publish server compatibility receipt

Exit: source SHA, named tests, raw logs, Windows GUI and/or dual AMD hardware evidence as required. Never claim PASS from a draft checklist.

## Batch 137 / kicker — Unscheduled master K

- [ ] **W137.01** [master:17.15] Publish Colibri E2E receipt
- [ ] **W137.02** [master:18.15] Publish agent reliability receipt
- [ ] **W137.03** [master:19.15] Publish DAP integration receipt
- [ ] **W137.04** [master:20.15] Publish terminal acceptance
- [ ] **W137.05** [master:21.15] Publish browser acceptance
- [ ] **W137.06** [master:22.15] Publish visual inference E2E receipt
- [ ] **W137.07** [master:23.15] Publish Sunshine acceptance
- [ ] **W137.08** [master:24.15] Publish ROM certification
- [ ] **W137.09** [master:25.15] Publish emulator certificate
- [ ] **W137.10** [master:26.15] Publish loader support matrix
- [ ] **W137.11** [master:27.15] Publish patch correctness receipt
- [ ] **W137.12** [master:28.15] Publish TTS acceptance
- [ ] **W137.13** [master:29.15] Publish config and security receipts
- [ ] **W137.14** [master:30.15] Block promotion on missing evidence
- [ ] **W137.15** [master:31.15] Freeze signed production certificate

Exit: source SHA, named tests, raw logs, Windows GUI and/or dual AMD hardware evidence as required. Never claim PASS from a draft checklist.

## Batch 138 / kicker — Quantization recheck

- [ ] **W138.01** [master:07.01] Enumerate R9700 and RX7800XT physical adapters
- [ ] **W138.02** [master:08.01] Discover SSM architecture in model metadata
- [ ] **W138.03** [master:09.01] Validate expert count and active-expert metadata
- [ ] **W138.04** [master:10.01] Freeze CPU range-coder golden vectors
- [ ] **W138.05** [master:11.01] Record exact physical GPU identities
- [ ] **W138.06** [master:12.01] Choose deterministic scalar baseline
- [ ] **W138.07** [master:13.01] Reset KV metadata on new request
- [ ] **W138.08** [master:14.01] Parse tokenizer metadata safely
- [ ] **W138.09** [master:15.01] Identify supported dense GPT model
- [ ] **W138.10** [master:16.01] Bind loopback server lifecycle
- [ ] **W138.11** [master:17.01] Discover local provider endpoint
- [ ] **W138.12** [master:18.01] Validate tool schema
- [ ] **W138.13** [master:19.01] Launch debug adapter process
- [ ] **W138.14** [master:20.01] Create native child process
- [ ] **W138.15** [master:21.01] Load HTTPS site

Exit: source SHA, named tests, raw logs, Windows GUI and/or dual AMD hardware evidence as required. Never claim PASS from a draft checklist.

## Batch 139 / kicker — Native runtime recheck

- [ ] **W139.01** [master:22.01] Capture fresh screen frame
- [ ] **W139.02** [master:23.01] Locate canonical Sunshine implementation
- [ ] **W139.03** [master:24.01] Version ROM format
- [ ] **W139.04** [master:25.01] Define supported emulated targets
- [ ] **W139.05** [master:26.01] Select GGUF path
- [ ] **W139.06** [master:27.01] Resolve original tensor by model SHA
- [ ] **W139.07** [master:28.01] Initialize native TTS backend
- [ ] **W139.08** [master:29.01] Define config schema/version
- [ ] **W139.09** [master:30.01] Record branch head SHA
- [ ] **W139.10** [master:31.01] Record model loading cold time
- [ ] **W139.11** [master:07.02] Verify PCI and vendor identity
- [ ] **W139.12** [master:08.02] Map input projection tensor shapes
- [ ] **W139.13** [master:09.02] Compare router top-k indices
- [ ] **W139.14** [master:10.02] Validate Fenwick update arithmetic
- [ ] **W139.15** [master:11.02] Assign layers by available VRAM

Exit: source SHA, named tests, raw logs, Windows GUI and/or dual AMD hardware evidence as required. Never claim PASS from a draft checklist.

## Batch 140 / kicker — Production recheck

- [ ] **W140.01** [master:12.02] Validate Q4_K unpacking
- [ ] **W140.02** [master:13.02] Reject overflow at max position
- [ ] **W140.03** [master:14.02] Validate vocabulary size
- [ ] **W140.04** [master:15.02] Identify Llama/Qwen attention
- [ ] **W140.05** [master:16.02] Implement model listing
- [ ] **W140.06** [master:17.02] Validate model listing schema
- [ ] **W140.07** [master:18.02] Check tool permission policy
- [ ] **W140.08** [master:19.02] Attach when advertised
- [ ] **W140.09** [master:20.02] Apply requested cwd
- [ ] **W140.10** [master:21.02] Handle certificate errors
- [ ] **W140.11** [master:22.02] Authenticate capture session
- [ ] **W140.12** [master:23.02] Identify build target
- [ ] **W140.13** [master:24.02] Bind source model SHA
- [ ] **W140.14** [master:25.02] Load canonical emulator implementation
- [ ] **W140.15** [master:26.02] Enumerate GGUF shards

Exit: source SHA, named tests, raw logs, Windows GUI and/or dual AMD hardware evidence as required. Never claim PASS from a draft checklist.

## Full product scope

Mandatory: 48 independent Beaconism gates and the complete 36-subsystem/backend definition of done. REAP/REAPSELF, Deep2 CPU/Vulkan, SSM, MoE, attention/GQA/MLA, KV, AMD dual GPU, residency and out-of-core, original architecture/ROM/emulator, Win32 launcher/editor, LSP/DAP/terminal/browser, agents/providers/MCP, ScreenPilot/Sunshine/audio, security/MASM/CMake, CI, installer and reproducible release must all meet their advertised scope.

Current blockers: Deep2 concurrent writes/first-divergent operator, real original Win32 GUI acceptance, REAPSELF entropy/semantic parity, Beaconism physical RAM/VRAM stress and device-loss, SSM/MoE hardware, clean-machine deployment and full release certificates.
