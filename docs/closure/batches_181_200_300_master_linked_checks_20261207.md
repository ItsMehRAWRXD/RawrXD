# RawrXD Wave 23 — B181–B200 (10 primary, 10 kicker × 15)

**Acceptance schedule, not a feature-completion claim.** Exactly 300 distinct existing source-master IDs are rotated below. The authoritative ledger remains [the 465-target master](./31_batch_465_target_ledger_20261207.md); no original target can be counted as completed twice even if scheduled in several waves. All 300 are unchecked. `CERTIFIED=0 PROMOTE=0`.

## Six-ledger 3/15 starters

| Ledger | First three priority finishers (exact master crosswalk) |
| --- | --- |
| REAPSELF | W181.01 → 01.01 Prove package-only reconstruction with original GGUF absent; W181.02 → 01.02 Confirm RAW and ZERO codec byte parity; W181.03 → 01.03 Confirm CONSTANT and REPEAT codec byte parity |
| Deep2 | W182.01 → 02.01 Capture CPU reference prefill logits; W182.02 → 02.02 Capture native prefill logits; W182.03 → 02.03 Report first-divergent token/op |
| Beaconism | W183.01 → 03.01 Enforce generation-qualified admission/release; W183.02 → 03.02 Reject stale/double lease release; W183.03 → 03.03 Coalesce same-tensor concurrent acquisitions |
| Original architecture | W184.01 → 04.01 Use actual immutable file-backed tensor bytes; W184.02 → 04.02 Enforce transactional patch publication; W184.03 → 04.03 Reconstruct base before patch reapply |
| Expanded IDE | W185.01 → 05.01 Preserve dirty-state across failed save; W185.02 → 05.02 Restore active tab selection on load failure; W185.03 → 05.03 Validate all tab identity boundaries |
| Production release | W186.01 → 06.01 Parse-check release verification scripts; W186.02 → 06.02 Reject certification without source SHA; W186.03 → 06.03 Verify receipt-to-source identity |

## What an actual PASS requires

Each target needs an immutable source commit ID, the changed runtime/source implementation if required, a relevant **passing** exact-head CTest or Windows/AMD hardware receipt, and the executable/model SHA-256. Queued/cancelled CI, unit mocks, static source assertions, branch creation and checklist generation are not product acceptance evidence. Original GUI, GPU-entropy parity, Deep2 numerical parity and release signing remain independent gates.

## Batch 181 / primary — REAPSELF (primary/kicker ledger)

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

**Exit criterion:** source-bound, relevant test/hardware receipt on one frozen revision; no missing-file or fallback masking.

## Batch 182 / primary — Deep2 (primary/kicker ledger)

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

**Exit criterion:** source-bound, relevant test/hardware receipt on one frozen revision; no missing-file or fallback masking.

## Batch 183 / primary — Beaconism (primary/kicker ledger)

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

**Exit criterion:** source-bound, relevant test/hardware receipt on one frozen revision; no missing-file or fallback masking.

## Batch 184 / primary — Original Architecture (primary/kicker ledger)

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

**Exit criterion:** source-bound, relevant test/hardware receipt on one frozen revision; no missing-file or fallback masking.

## Batch 185 / primary — Expanded IDE (primary/kicker ledger)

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

**Exit criterion:** source-bound, relevant test/hardware receipt on one frozen revision; no missing-file or fallback masking.

## Batch 186 / primary — Production Release (primary/kicker ledger)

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

**Exit criterion:** source-bound, relevant test/hardware receipt on one frozen revision; no missing-file or fallback masking.

## Batch 187 / primary — Browser & WebView (25-wave expansion)

- [ ] **W187.01** [master:21.01] Load HTTPS site
- [ ] **W187.02** [master:21.02] Handle certificate errors
- [ ] **W187.03** [master:21.03] Navigate forward/back
- [ ] **W187.04** [master:21.04] Expose DOM title
- [ ] **W187.05** [master:21.05] Expose DOM body
- [ ] **W187.06** [master:21.06] Implement limited JS bridge
- [ ] **W187.07** [master:21.07] Prevent cross-origin leakage
- [ ] **W187.08** [master:21.08] Cancel navigation
- [ ] **W187.09** [master:21.09] Handle offline mode
- [ ] **W187.10** [master:21.10] Dispose navigation callbacks
- [ ] **W187.11** [master:21.11] Isolate browser sessions
- [ ] **W187.12** [master:21.12] Invoke browser agent tool
- [ ] **W187.13** [master:21.13] Observe WebView dependency packaging
- [ ] **W187.14** [master:21.14] Test repeated open/close
- [ ] **W187.15** [master:21.15] Publish browser acceptance

**Exit criterion:** source-bound, relevant test/hardware receipt on one frozen revision; no missing-file or fallback masking.

## Batch 188 / primary — ScreenPilot Vision (25-wave expansion)

- [ ] **W188.01** [master:22.01] Capture fresh screen frame
- [ ] **W188.02** [master:22.02] Authenticate capture session
- [ ] **W188.03** [master:22.03] Enforce user action permissions
- [ ] **W188.04** [master:22.04] Reject stale screenshot
- [ ] **W188.05** [master:22.05] Preserve monitor geometry
- [ ] **W188.06** [master:22.06] Calibrate DPI scaling
- [ ] **W188.07** [master:22.07] Support multi-monitor coordinates
- [ ] **W188.08** [master:22.08] Connect actual vision model
- [ ] **W188.09** [master:22.09] Generate structured observation
- [ ] **W188.10** [master:22.10] Plan bounded actions
- [ ] **W188.11** [master:22.11] Validate mouse coordinates
- [ ] **W188.12** [master:22.12] Validate keyboard action policy
- [ ] **W188.13** [master:22.13] Cancel in-progress action
- [ ] **W188.14** [master:22.14] Stress see-reason-act loop
- [ ] **W188.15** [master:22.15] Publish visual inference E2E receipt

**Exit criterion:** source-bound, relevant test/hardware receipt on one frozen revision; no missing-file or fallback masking.

## Batch 189 / primary — Sunshine Integration (25-wave expansion)

- [ ] **W189.01** [master:23.01] Locate canonical Sunshine implementation
- [ ] **W189.02** [master:23.02] Identify build target
- [ ] **W189.03** [master:23.03] Link native IDE command
- [ ] **W189.04** [master:23.04] Expose configuration surface
- [ ] **W189.05** [master:23.05] Start and stop engine safely
- [ ] **W189.06** [master:23.06] Validate capture/display pipeline
- [ ] **W189.07** [master:23.07] Validate input routing
- [ ] **W189.08** [master:23.08] Constrain network exposure
- [ ] **W189.09** [master:23.09] Authenticate sessions
- [ ] **W189.10** [master:23.10] Handle reconnect
- [ ] **W189.11** [master:23.11] Handle display resolution change
- [ ] **W189.12** [master:23.12] Handle encoder failure
- [ ] **W189.13** [master:23.13] Test Windows runtime lifecycle
- [ ] **W189.14** [master:23.14] Package required components
- [ ] **W189.15** [master:23.15] Publish Sunshine acceptance

**Exit criterion:** source-bound, relevant test/hardware receipt on one frozen revision; no missing-file or fallback masking.

## Batch 190 / primary — REAP Model ROM (25-wave expansion)

- [ ] **W190.01** [master:24.01] Version ROM format
- [ ] **W190.02** [master:24.02] Bind source model SHA
- [ ] **W190.03** [master:24.03] Enumerate stored tensors
- [ ] **W190.04** [master:24.04] Preserve reconstruction metadata
- [ ] **W190.05** [master:24.05] Validate physical offsets
- [ ] **W190.06** [master:24.06] Verify ROM manifest checksum
- [ ] **W190.07** [master:24.07] Reject corrupt ROM input
- [ ] **W190.08** [master:24.08] Support stream-only ROM loader
- [ ] **W190.09** [master:24.09] Map ROM architecture
- [ ] **W190.10** [master:24.10] Connect REAPSELF records
- [ ] **W190.11** [master:24.11] Connect Deep2 runtime
- [ ] **W190.12** [master:24.12] Support format migration
- [ ] **W190.13** [master:24.13] Prove exact reconstruction where promised
- [ ] **W190.14** [master:24.14] Test memory-bounded ROM decode
- [ ] **W190.15** [master:24.15] Publish ROM certification

**Exit criterion:** source-bound, relevant test/hardware receipt on one frozen revision; no missing-file or fallback masking.

## Batch 191 / kicker — Universal Emulator (25-wave expansion)

- [ ] **W191.01** [master:25.01] Define supported emulated targets
- [ ] **W191.02** [master:25.02] Load canonical emulator implementation
- [ ] **W191.03** [master:25.03] Implement memory address model
- [ ] **W191.04** [master:25.04] Implement CPU/device register abstraction
- [ ] **W191.05** [master:25.05] Decode valid instructions
- [ ] **W191.06** [master:25.06] Trap invalid instructions
- [ ] **W191.07** [master:25.07] Validate resource bounds
- [ ] **W191.08** [master:25.08] Test deterministic execution
- [ ] **W191.09** [master:25.09] Expose step/run/pause API
- [ ] **W191.10** [master:25.10] Connect DAP debugger
- [ ] **W191.11** [master:25.11] Connect IDE view
- [ ] **W191.12** [master:25.12] Integrate ROM model loader
- [ ] **W191.13** [master:25.13] Handle unsupported target explicitly
- [ ] **W191.14** [master:25.14] Test real representative workload
- [ ] **W191.15** [master:25.15] Publish emulator certificate

**Exit criterion:** source-bound, relevant test/hardware receipt on one frozen revision; no missing-file or fallback masking.

## Batch 192 / kicker — Canonical Model Loader (25-wave expansion)

- [ ] **W192.01** [master:26.01] Select GGUF path
- [ ] **W192.02** [master:26.02] Enumerate GGUF shards
- [ ] **W192.03** [master:26.03] Select REAP package
- [ ] **W192.04** [master:26.04] Select REAPSELF package
- [ ] **W192.05** [master:26.05] Select ROM image
- [ ] **W192.06** [master:26.06] Validate container metadata
- [ ] **W192.07** [master:26.07] Validate tokenizer compatibility
- [ ] **W192.08** [master:26.08] Determine architecture
- [ ] **W192.09** [master:26.09] Choose CPU/Vulkan backend
- [ ] **W192.10** [master:26.10] Request residency admission
- [ ] **W192.11** [master:26.11] Report progress
- [ ] **W192.12** [master:26.12] Support cancellation
- [ ] **W192.13** [master:26.13] Handle clean unload
- [ ] **W192.14** [master:26.14] Recover from bad package
- [ ] **W192.15** [master:26.15] Publish loader support matrix

**Exit criterion:** source-bound, relevant test/hardware receipt on one frozen revision; no missing-file or fallback masking.

## Batch 193 / kicker — Runtime Hotpatching (25-wave expansion)

- [ ] **W193.01** [master:27.01] Resolve original tensor by model SHA
- [ ] **W193.02** [master:27.02] Validate patch type
- [ ] **W193.03** [master:27.03] Validate patch range
- [ ] **W193.04** [master:27.04] Bound patch allocation
- [ ] **W193.05** [master:27.05] Apply patch transactionally
- [ ] **W193.06** [master:27.06] Rollback after read failure
- [ ] **W193.07** [master:27.07] Reconstruct immutable base
- [ ] **W193.08** [master:27.08] Avoid patch ordering drift
- [ ] **W193.09** [master:27.09] Invalidate CPU cache
- [ ] **W193.10** [master:27.10] Invalidate GPU residency
- [ ] **W193.11** [master:27.11] Coordinate active requests
- [ ] **W193.12** [master:27.12] Reject stale model identity
- [ ] **W193.13** [master:27.13] Exercise concurrent patch attempts
- [ ] **W193.14** [master:27.14] Remove archived no-op patch symbols
- [ ] **W193.15** [master:27.15] Publish patch correctness receipt

**Exit criterion:** source-bound, relevant test/hardware receipt on one frozen revision; no missing-file or fallback masking.

## Batch 194 / kicker — TTS Engine (25-wave expansion)

- [ ] **W194.01** [master:28.01] Initialize native TTS backend
- [ ] **W194.02** [master:28.02] Enumerate installed voices
- [ ] **W194.03** [master:28.03] Select requested voice
- [ ] **W194.04** [master:28.04] Normalize UTF-8 input
- [ ] **W194.05** [master:28.05] Handle punctuation and pauses
- [ ] **W194.06** [master:28.06] Stream synthesized samples
- [ ] **W194.07** [master:28.07] Cancel synthesis
- [ ] **W194.08** [master:28.08] Reject empty text
- [ ] **W194.09** [master:28.09] Handle lost output device
- [ ] **W194.10** [master:28.10] Recover after TTS failure
- [ ] **W194.11** [master:28.11] Release audio buffers
- [ ] **W194.12** [master:28.12] Expose IDE UI control
- [ ] **W194.13** [master:28.13] Expose agent tool safely
- [ ] **W194.14** [master:28.14] Test 100 repeated syntheses
- [ ] **W194.15** [master:28.15] Publish TTS acceptance

**Exit criterion:** source-bound, relevant test/hardware receipt on one frozen revision; no missing-file or fallback masking.

## Batch 195 / kicker — Configuration & Crypto (25-wave expansion)

- [ ] **W195.01** [master:29.01] Define config schema/version
- [ ] **W195.02** [master:29.02] Load persisted settings
- [ ] **W195.03** [master:29.03] Apply environment overrides
- [ ] **W195.04** [master:29.04] Apply CLI precedence
- [ ] **W195.05** [master:29.05] Reject invalid GPU selection
- [ ] **W195.06** [master:29.06] Validate model paths
- [ ] **W195.07** [master:29.07] Validate server endpoints
- [ ] **W195.08** [master:29.08] Migrate old configuration
- [ ] **W195.09** [master:29.09] Inventory Carmilla cipher algorithm
- [ ] **W195.10** [master:29.10] Verify nonce uniqueness
- [ ] **W195.11** [master:29.11] Verify key lifecycle
- [ ] **W195.12** [master:29.12] Reject tampered encrypted package
- [ ] **W195.13** [master:29.13] Detect embedded secrets
- [ ] **W195.14** [master:29.14] Validate dependency provenance
- [ ] **W195.15** [master:29.15] Publish config and security receipts

**Exit criterion:** source-bound, relevant test/hardware receipt on one frozen revision; no missing-file or fallback masking.

## Batch 196 / kicker — CI, Stubs & Packaging (25-wave expansion)

- [ ] **W196.01** [master:30.01] Record branch head SHA
- [ ] **W196.02** [master:30.02] Deduplicate redundant CI triggers
- [ ] **W196.03** [master:30.03] Compile clean Win32 Release
- [ ] **W196.04** [master:30.04] Compile independent C++17 tests
- [ ] **W196.05** [master:30.05] Register complete CTest suite
- [ ] **W196.06** [master:30.06] Retain JUnit and failure logs
- [ ] **W196.07** [master:30.07] Enumerate linked native symbols
- [ ] **W196.08** [master:30.08] Identify reachable no-op stubs
- [ ] **W196.09** [master:30.09] Replace production placeholders
- [ ] **W196.10** [master:30.10] Exclude archived reference objects
- [ ] **W196.11** [master:30.11] Inventory runtime dependencies
- [ ] **W196.12** [master:30.12] Build portable artifact
- [ ] **W196.13** [master:30.13] Generate artifact SHA-256 manifest
- [ ] **W196.14** [master:30.14] Perform clean checkout smoke
- [ ] **W196.15** [master:30.15] Block promotion on missing evidence

**Exit criterion:** source-bound, relevant test/hardware receipt on one frozen revision; no missing-file or fallback masking.

## Batch 197 / kicker — Performance, Soak & Certification (25-wave expansion)

- [ ] **W197.01** [master:31.01] Record model loading cold time
- [ ] **W197.02** [master:31.02] Record REAPSELF package loading time
- [ ] **W197.03** [master:31.03] Measure cold prefill TPS
- [ ] **W197.04** [master:31.04] Measure warm prefill TPS
- [ ] **W197.05** [master:31.05] Measure sustained decode TPS
- [ ] **W197.06** [master:31.06] Record RAM/VRAM peak
- [ ] **W197.07** [master:31.07] Record GPU submissions per token
- [ ] **W197.08** [master:31.08] Measure cache hit ratio
- [ ] **W197.09** [master:31.09] Measure reconstruction throughput
- [ ] **W197.10** [master:31.10] Run R9700-only endurance
- [ ] **W197.11** [master:31.11] Run RX7800XT-only endurance
- [ ] **W197.12** [master:31.12] Run dual-GPU endurance
- [ ] **W197.13** [master:31.13] Run cancellation/device-loss storm
- [ ] **W197.14** [master:31.14] Verify source-bound all-green receipts
- [ ] **W197.15** [master:31.15] Freeze signed production certificate

**Exit criterion:** source-bound, relevant test/hardware receipt on one frozen revision; no missing-file or fallback masking.

## Batch 198 / kicker — Vulkan Q4/Q6 GEMV (25-wave expansion)

- [ ] **W198.01** [master:07.01] Enumerate R9700 and RX7800XT physical adapters
- [ ] **W198.02** [master:07.02] Verify PCI and vendor identity
- [ ] **W198.03** [master:07.03] Validate Q4_K packed block geometry
- [ ] **W198.04** [master:07.04] Verify Q4_K block-wise dot products
- [ ] **W198.05** [master:07.05] Validate Q6_K scales and zero points
- [ ] **W198.06** [master:07.06] Compare Vulkan GEMV output to scalar CPU
- [ ] **W198.07** [master:07.07] Bound shader dispatch dimensions
- [ ] **W198.08** [master:07.08] Reject zero-size dispatch
- [ ] **W198.09** [master:07.09] Test 5632-to-32000 lm_head geometry
- [ ] **W198.10** [master:07.10] Isolate first divergent reduction op
- [ ] **W198.11** [master:07.11] Validate accumulator precision
- [ ] **W198.12** [master:07.12] Test descriptor lifetime across dispatch
- [ ] **W198.13** [master:07.13] Test async fence completion
- [ ] **W198.14** [master:07.14] Benchmark warm/cold GPU decode
- [ ] **W198.15** [master:07.15] Publish Q4/Q6 GPU parity receipt

**Exit criterion:** source-bound, relevant test/hardware receipt on one frozen revision; no missing-file or fallback masking.

## Batch 199 / kicker — SSM/Mamba Kernels (25-wave expansion)

- [ ] **W199.01** [master:08.01] Discover SSM architecture in model metadata
- [ ] **W199.02** [master:08.02] Map input projection tensor shapes
- [ ] **W199.03** [master:08.03] Implement depthwise causal conv1d
- [ ] **W199.04** [master:08.04] Verify convolution padding boundaries
- [ ] **W199.05** [master:08.05] Verify recurrent scan state
- [ ] **W199.06** [master:08.06] Handle state reset on new request
- [ ] **W199.07** [master:08.07] Reject state dimension overflow
- [ ] **W199.08** [master:08.08] Support chunked prefill
- [ ] **W199.09** [master:08.09] Support token-by-token decode
- [ ] **W199.10** [master:08.10] Synchronize SSM buffers with KV path
- [ ] **W199.11** [master:08.11] Compare CPU and GPU SSM outputs
- [ ] **W199.12** [master:08.12] Test two concurrent SSM sessions
- [ ] **W199.13** [master:08.13] Test cancellation mid-scan
- [ ] **W199.14** [master:08.14] Measure SSM throughput
- [ ] **W199.15** [master:08.15] Publish SSM GPU certificate

**Exit criterion:** source-bound, relevant test/hardware receipt on one frozen revision; no missing-file or fallback masking.

## Batch 200 / kicker — Native MoE Stability (25-wave expansion)

- [ ] **W200.01** [master:09.01] Validate expert count and active-expert metadata
- [ ] **W200.02** [master:09.02] Compare router top-k indices
- [ ] **W200.03** [master:09.03] Verify expert weight quantization
- [ ] **W200.04** [master:09.04] Implement safe expert GEMV dispatch
- [ ] **W200.05** [master:09.05] Verify routing permutation
- [ ] **W200.06** [master:09.06] Implement bounded dispatch batching
- [ ] **W200.07** [master:09.07] Synchronize expert output reduction
- [ ] **W200.08** [master:09.08] Recover from injected device loss
- [ ] **W200.09** [master:09.09] Quarantine only failing GPU
- [ ] **W200.10** [master:09.10] Free stale command buffers
- [ ] **W200.11** [master:09.11] Recompute state after fallback
- [ ] **W200.12** [master:09.12] Test 24/128 expert reduction semantics
- [ ] **W200.13** [master:09.13] Compare original/reduced coherent generation
- [ ] **W200.14** [master:09.14] Run 1K-token MoE endurance
- [ ] **W200.15** [master:09.15] Publish device-loss-free MoE receipt

**Exit criterion:** source-bound, relevant test/hardware receipt on one frozen revision; no missing-file or fallback masking.

