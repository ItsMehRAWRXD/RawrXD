# RawrXD — Wave 19 B121–140: 300 exact master-linked acceptance checks

**Status: all unchecked.** This is a 20 × 15 execution rotation of 300 unique already-existing requirements from the authoritative [465-target master](./31_batch_465_target_ledger_20261207.md), *not* 300 new inventions or finished implementations. The other 165 master targets remain mandatory. Release promotion stays **0** until actual evidence on one immutable revision proves all gates.

## Six-ledger first 3/15 finisher allocation

| Ledger | Three exact master-linked first finishers |
| --- | --- |
| REAPSELF | W121.01 → 01.01: Prove package-only reconstruction with original GGUF absent; W121.02 → 01.02: Confirm RAW and ZERO codec byte parity; W121.03 → 01.03: Confirm CONSTANT and REPEAT codec byte parity |
| Deep2 | W122.01 → 02.01: Capture CPU reference prefill logits; W122.02 → 02.02: Capture native prefill logits; W122.03 → 02.03: Report first-divergent token/op |
| Beaconism | W123.01 → 03.01: Enforce generation-qualified admission/release; W123.02 → 03.02: Reject stale/double lease release; W123.03 → 03.03: Coalesce same-tensor concurrent acquisitions |
| Original architecture | W124.01 → 04.01: Use actual immutable file-backed tensor bytes; W124.02 → 04.02: Enforce transactional patch publication; W124.03 → 04.03: Reconstruct base before patch reapply |
| Expanded IDE | W125.01 → 05.01: Preserve dirty-state across failed save; W125.02 → 05.02: Restore active tab selection on load failure; W125.03 → 05.03: Validate all tab identity boundaries |
| Production release | W126.01 → 06.01: Parse-check release verification scripts; W126.02 → 06.02: Reject certification without source SHA; W126.03 → 06.03: Verify receipt-to-source identity |

## Evidence and independence contract

Each item starts unchecked. Never interpret source-only commits, draft PRs, synthetic tests, queued/cancelled CI, or a release manifest as a passing runtime/hardware seal. To check a target, record tested source SHA, binary/model hashes, test/log receipt, and actual Windows/AMD device identity if applicable. A master ID may be scheduled in multiple waves but is counted **once** in overall unique scope.

## Batch 121 / primary — REAPSELF (primary/kicker ledger)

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

**Acceptance:** source-backed regression and exact SHA-bound runtime/GUI/hardware evidence where required; a checkbox without receipt is not PASS.

## Batch 122 / primary — Deep2 (primary/kicker ledger)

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

**Acceptance:** source-backed regression and exact SHA-bound runtime/GUI/hardware evidence where required; a checkbox without receipt is not PASS.

## Batch 123 / primary — Beaconism (primary/kicker ledger)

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

**Acceptance:** source-backed regression and exact SHA-bound runtime/GUI/hardware evidence where required; a checkbox without receipt is not PASS.

## Batch 124 / primary — Original Architecture (primary/kicker ledger)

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

**Acceptance:** source-backed regression and exact SHA-bound runtime/GUI/hardware evidence where required; a checkbox without receipt is not PASS.

## Batch 125 / primary — Expanded IDE (primary/kicker ledger)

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

**Acceptance:** source-backed regression and exact SHA-bound runtime/GUI/hardware evidence where required; a checkbox without receipt is not PASS.

## Batch 126 / primary — Production Release (primary/kicker ledger)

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

**Acceptance:** source-backed regression and exact SHA-bound runtime/GUI/hardware evidence where required; a checkbox without receipt is not PASS.

## Batch 127 / primary — Colibri Provider (25-wave expansion)

- [ ] **W127.01** [master:17.01] Discover local provider endpoint
- [ ] **W127.02** [master:17.02] Validate model listing schema
- [ ] **W127.03** [master:17.03] Select provider model
- [ ] **W127.04** [master:17.04] Forward generation request
- [ ] **W127.05** [master:17.05] Receive streaming SSE
- [ ] **W127.06** [master:17.06] Handle empty chunks
- [ ] **W127.07** [master:17.07] Handle malformed JSON chunks
- [ ] **W127.08** [master:17.08] Cancel in-flight request
- [ ] **W127.09** [master:17.09] Reconnect after transport loss
- [ ] **W127.10** [master:17.10] Enforce timeout
- [ ] **W127.11** [master:17.11] Prevent duplicate emitted tokens
- [ ] **W127.12** [master:17.12] Expose provider health to UI
- [ ] **W127.13** [master:17.13] Integrate agent execution
- [ ] **W127.14** [master:17.14] Record provider fallback reason
- [ ] **W127.15** [master:17.15] Publish Colibri E2E receipt

**Acceptance:** source-backed regression and exact SHA-bound runtime/GUI/hardware evidence where required; a checkbox without receipt is not PASS.

## Batch 128 / primary — Agentic Runtime (25-wave expansion)

- [ ] **W128.01** [master:18.01] Validate tool schema
- [ ] **W128.02** [master:18.02] Check tool permission policy
- [ ] **W128.03** [master:18.03] Bind authorized model endpoint
- [ ] **W128.04** [master:18.04] Track per-agent conversation
- [ ] **W128.05** [master:18.05] Constrain tool recursion
- [ ] **W128.06** [master:18.06] Capture stdout/stderr separately
- [ ] **W128.07** [master:18.07] Return exact process exit code
- [ ] **W128.08** [master:18.08] Apply tool-call timeout
- [ ] **W128.09** [master:18.09] Cancel spawned commands
- [ ] **W128.10** [master:18.10] Prevent stale result reuse
- [ ] **W128.11** [master:18.11] Support workspace file operations
- [ ] **W128.12** [master:18.12] Support browser and debugger tools
- [ ] **W128.13** [master:18.13] Test repeated tool-failure recovery
- [ ] **W128.14** [master:18.14] Benchmark cold and warm runs
- [ ] **W128.15** [master:18.15] Publish agent reliability receipt

**Acceptance:** source-backed regression and exact SHA-bound runtime/GUI/hardware evidence where required; a checkbox without receipt is not PASS.

## Batch 129 / primary — Debug Adapter (DAP) (25-wave expansion)

- [ ] **W129.01** [master:19.01] Launch debug adapter process
- [ ] **W129.02** [master:19.02] Attach when advertised
- [ ] **W129.03** [master:19.03] Set and clear breakpoints
- [ ] **W129.04** [master:19.04] Verify conditional breakpoint handling
- [ ] **W129.05** [master:19.05] Step over
- [ ] **W129.06** [master:19.06] Step into
- [ ] **W129.07** [master:19.07] Step out
- [ ] **W129.08** [master:19.08] Pause and continue
- [ ] **W129.09** [master:19.09] Inspect stack frames
- [ ] **W129.10** [master:19.10] Inspect variables and threads
- [ ] **W129.11** [master:19.11] Capture debugger stdout/stderr
- [ ] **W129.12** [master:19.12] Propagate target exit status
- [ ] **W129.13** [master:19.13] Restart debug session
- [ ] **W129.14** [master:19.14] Clean stale debug resources
- [ ] **W129.15** [master:19.15] Publish DAP integration receipt

**Acceptance:** source-backed regression and exact SHA-bound runtime/GUI/hardware evidence where required; a checkbox without receipt is not PASS.

## Batch 130 / primary — Integrated Terminal (25-wave expansion)

- [ ] **W130.01** [master:20.01] Create native child process
- [ ] **W130.02** [master:20.02] Apply requested cwd
- [ ] **W130.03** [master:20.03] Inject environment block
- [ ] **W130.04** [master:20.04] Write stdin reliably
- [ ] **W130.05** [master:20.05] Capture stdout
- [ ] **W130.06** [master:20.06] Capture stderr
- [ ] **W130.07** [master:20.07] Report exact exit code
- [ ] **W130.08** [master:20.08] Support Unicode output
- [ ] **W130.09** [master:20.09] Cancel active command
- [ ] **W130.10** [master:20.10] Terminate orphan child
- [ ] **W130.11** [master:20.11] Resize terminal viewport
- [ ] **W130.12** [master:20.12] Select shell profile
- [ ] **W130.13** [master:20.13] Reopen terminal session
- [ ] **W130.14** [master:20.14] Stress repeated command execution
- [ ] **W130.15** [master:20.15] Publish terminal acceptance

**Acceptance:** source-backed regression and exact SHA-bound runtime/GUI/hardware evidence where required; a checkbox without receipt is not PASS.

## Batch 131 / kicker — Browser & WebView (25-wave expansion)

- [ ] **W131.01** [master:21.01] Load HTTPS site
- [ ] **W131.02** [master:21.02] Handle certificate errors
- [ ] **W131.03** [master:21.03] Navigate forward/back
- [ ] **W131.04** [master:21.04] Expose DOM title
- [ ] **W131.05** [master:21.05] Expose DOM body
- [ ] **W131.06** [master:21.06] Implement limited JS bridge
- [ ] **W131.07** [master:21.07] Prevent cross-origin leakage
- [ ] **W131.08** [master:21.08] Cancel navigation
- [ ] **W131.09** [master:21.09] Handle offline mode
- [ ] **W131.10** [master:21.10] Dispose navigation callbacks
- [ ] **W131.11** [master:21.11] Isolate browser sessions
- [ ] **W131.12** [master:21.12] Invoke browser agent tool
- [ ] **W131.13** [master:21.13] Observe WebView dependency packaging
- [ ] **W131.14** [master:21.14] Test repeated open/close
- [ ] **W131.15** [master:21.15] Publish browser acceptance

**Acceptance:** source-backed regression and exact SHA-bound runtime/GUI/hardware evidence where required; a checkbox without receipt is not PASS.

## Batch 132 / kicker — ScreenPilot Vision (25-wave expansion)

- [ ] **W132.01** [master:22.01] Capture fresh screen frame
- [ ] **W132.02** [master:22.02] Authenticate capture session
- [ ] **W132.03** [master:22.03] Enforce user action permissions
- [ ] **W132.04** [master:22.04] Reject stale screenshot
- [ ] **W132.05** [master:22.05] Preserve monitor geometry
- [ ] **W132.06** [master:22.06] Calibrate DPI scaling
- [ ] **W132.07** [master:22.07] Support multi-monitor coordinates
- [ ] **W132.08** [master:22.08] Connect actual vision model
- [ ] **W132.09** [master:22.09] Generate structured observation
- [ ] **W132.10** [master:22.10] Plan bounded actions
- [ ] **W132.11** [master:22.11] Validate mouse coordinates
- [ ] **W132.12** [master:22.12] Validate keyboard action policy
- [ ] **W132.13** [master:22.13] Cancel in-progress action
- [ ] **W132.14** [master:22.14] Stress see-reason-act loop
- [ ] **W132.15** [master:22.15] Publish visual inference E2E receipt

**Acceptance:** source-backed regression and exact SHA-bound runtime/GUI/hardware evidence where required; a checkbox without receipt is not PASS.

## Batch 133 / kicker — Sunshine Integration (25-wave expansion)

- [ ] **W133.01** [master:23.01] Locate canonical Sunshine implementation
- [ ] **W133.02** [master:23.02] Identify build target
- [ ] **W133.03** [master:23.03] Link native IDE command
- [ ] **W133.04** [master:23.04] Expose configuration surface
- [ ] **W133.05** [master:23.05] Start and stop engine safely
- [ ] **W133.06** [master:23.06] Validate capture/display pipeline
- [ ] **W133.07** [master:23.07] Validate input routing
- [ ] **W133.08** [master:23.08] Constrain network exposure
- [ ] **W133.09** [master:23.09] Authenticate sessions
- [ ] **W133.10** [master:23.10] Handle reconnect
- [ ] **W133.11** [master:23.11] Handle display resolution change
- [ ] **W133.12** [master:23.12] Handle encoder failure
- [ ] **W133.13** [master:23.13] Test Windows runtime lifecycle
- [ ] **W133.14** [master:23.14] Package required components
- [ ] **W133.15** [master:23.15] Publish Sunshine acceptance

**Acceptance:** source-backed regression and exact SHA-bound runtime/GUI/hardware evidence where required; a checkbox without receipt is not PASS.

## Batch 134 / kicker — REAP Model ROM (25-wave expansion)

- [ ] **W134.01** [master:24.01] Version ROM format
- [ ] **W134.02** [master:24.02] Bind source model SHA
- [ ] **W134.03** [master:24.03] Enumerate stored tensors
- [ ] **W134.04** [master:24.04] Preserve reconstruction metadata
- [ ] **W134.05** [master:24.05] Validate physical offsets
- [ ] **W134.06** [master:24.06] Verify ROM manifest checksum
- [ ] **W134.07** [master:24.07] Reject corrupt ROM input
- [ ] **W134.08** [master:24.08] Support stream-only ROM loader
- [ ] **W134.09** [master:24.09] Map ROM architecture
- [ ] **W134.10** [master:24.10] Connect REAPSELF records
- [ ] **W134.11** [master:24.11] Connect Deep2 runtime
- [ ] **W134.12** [master:24.12] Support format migration
- [ ] **W134.13** [master:24.13] Prove exact reconstruction where promised
- [ ] **W134.14** [master:24.14] Test memory-bounded ROM decode
- [ ] **W134.15** [master:24.15] Publish ROM certification

**Acceptance:** source-backed regression and exact SHA-bound runtime/GUI/hardware evidence where required; a checkbox without receipt is not PASS.

## Batch 135 / kicker — Universal Emulator (25-wave expansion)

- [ ] **W135.01** [master:25.01] Define supported emulated targets
- [ ] **W135.02** [master:25.02] Load canonical emulator implementation
- [ ] **W135.03** [master:25.03] Implement memory address model
- [ ] **W135.04** [master:25.04] Implement CPU/device register abstraction
- [ ] **W135.05** [master:25.05] Decode valid instructions
- [ ] **W135.06** [master:25.06] Trap invalid instructions
- [ ] **W135.07** [master:25.07] Validate resource bounds
- [ ] **W135.08** [master:25.08] Test deterministic execution
- [ ] **W135.09** [master:25.09] Expose step/run/pause API
- [ ] **W135.10** [master:25.10] Connect DAP debugger
- [ ] **W135.11** [master:25.11] Connect IDE view
- [ ] **W135.12** [master:25.12] Integrate ROM model loader
- [ ] **W135.13** [master:25.13] Handle unsupported target explicitly
- [ ] **W135.14** [master:25.14] Test real representative workload
- [ ] **W135.15** [master:25.15] Publish emulator certificate

**Acceptance:** source-backed regression and exact SHA-bound runtime/GUI/hardware evidence where required; a checkbox without receipt is not PASS.

## Batch 136 / kicker — Canonical Model Loader (25-wave expansion)

- [ ] **W136.01** [master:26.01] Select GGUF path
- [ ] **W136.02** [master:26.02] Enumerate GGUF shards
- [ ] **W136.03** [master:26.03] Select REAP package
- [ ] **W136.04** [master:26.04] Select REAPSELF package
- [ ] **W136.05** [master:26.05] Select ROM image
- [ ] **W136.06** [master:26.06] Validate container metadata
- [ ] **W136.07** [master:26.07] Validate tokenizer compatibility
- [ ] **W136.08** [master:26.08] Determine architecture
- [ ] **W136.09** [master:26.09] Choose CPU/Vulkan backend
- [ ] **W136.10** [master:26.10] Request residency admission
- [ ] **W136.11** [master:26.11] Report progress
- [ ] **W136.12** [master:26.12] Support cancellation
- [ ] **W136.13** [master:26.13] Handle clean unload
- [ ] **W136.14** [master:26.14] Recover from bad package
- [ ] **W136.15** [master:26.15] Publish loader support matrix

**Acceptance:** source-backed regression and exact SHA-bound runtime/GUI/hardware evidence where required; a checkbox without receipt is not PASS.

## Batch 137 / kicker — Runtime Hotpatching (25-wave expansion)

- [ ] **W137.01** [master:27.01] Resolve original tensor by model SHA
- [ ] **W137.02** [master:27.02] Validate patch type
- [ ] **W137.03** [master:27.03] Validate patch range
- [ ] **W137.04** [master:27.04] Bound patch allocation
- [ ] **W137.05** [master:27.05] Apply patch transactionally
- [ ] **W137.06** [master:27.06] Rollback after read failure
- [ ] **W137.07** [master:27.07] Reconstruct immutable base
- [ ] **W137.08** [master:27.08] Avoid patch ordering drift
- [ ] **W137.09** [master:27.09] Invalidate CPU cache
- [ ] **W137.10** [master:27.10] Invalidate GPU residency
- [ ] **W137.11** [master:27.11] Coordinate active requests
- [ ] **W137.12** [master:27.12] Reject stale model identity
- [ ] **W137.13** [master:27.13] Exercise concurrent patch attempts
- [ ] **W137.14** [master:27.14] Remove archived no-op patch symbols
- [ ] **W137.15** [master:27.15] Publish patch correctness receipt

**Acceptance:** source-backed regression and exact SHA-bound runtime/GUI/hardware evidence where required; a checkbox without receipt is not PASS.

## Batch 138 / kicker — TTS Engine (25-wave expansion)

- [ ] **W138.01** [master:28.01] Initialize native TTS backend
- [ ] **W138.02** [master:28.02] Enumerate installed voices
- [ ] **W138.03** [master:28.03] Select requested voice
- [ ] **W138.04** [master:28.04] Normalize UTF-8 input
- [ ] **W138.05** [master:28.05] Handle punctuation and pauses
- [ ] **W138.06** [master:28.06] Stream synthesized samples
- [ ] **W138.07** [master:28.07] Cancel synthesis
- [ ] **W138.08** [master:28.08] Reject empty text
- [ ] **W138.09** [master:28.09] Handle lost output device
- [ ] **W138.10** [master:28.10] Recover after TTS failure
- [ ] **W138.11** [master:28.11] Release audio buffers
- [ ] **W138.12** [master:28.12] Expose IDE UI control
- [ ] **W138.13** [master:28.13] Expose agent tool safely
- [ ] **W138.14** [master:28.14] Test 100 repeated syntheses
- [ ] **W138.15** [master:28.15] Publish TTS acceptance

**Acceptance:** source-backed regression and exact SHA-bound runtime/GUI/hardware evidence where required; a checkbox without receipt is not PASS.

## Batch 139 / kicker — Configuration & Crypto (25-wave expansion)

- [ ] **W139.01** [master:29.01] Define config schema/version
- [ ] **W139.02** [master:29.02] Load persisted settings
- [ ] **W139.03** [master:29.03] Apply environment overrides
- [ ] **W139.04** [master:29.04] Apply CLI precedence
- [ ] **W139.05** [master:29.05] Reject invalid GPU selection
- [ ] **W139.06** [master:29.06] Validate model paths
- [ ] **W139.07** [master:29.07] Validate server endpoints
- [ ] **W139.08** [master:29.08] Migrate old configuration
- [ ] **W139.09** [master:29.09] Inventory Carmilla cipher algorithm
- [ ] **W139.10** [master:29.10] Verify nonce uniqueness
- [ ] **W139.11** [master:29.11] Verify key lifecycle
- [ ] **W139.12** [master:29.12] Reject tampered encrypted package
- [ ] **W139.13** [master:29.13] Detect embedded secrets
- [ ] **W139.14** [master:29.14] Validate dependency provenance
- [ ] **W139.15** [master:29.15] Publish config and security receipts

**Acceptance:** source-backed regression and exact SHA-bound runtime/GUI/hardware evidence where required; a checkbox without receipt is not PASS.

## Batch 140 / kicker — CI, Stubs & Packaging (25-wave expansion)

- [ ] **W140.01** [master:30.01] Record branch head SHA
- [ ] **W140.02** [master:30.02] Deduplicate redundant CI triggers
- [ ] **W140.03** [master:30.03] Compile clean Win32 Release
- [ ] **W140.04** [master:30.04] Compile independent C++17 tests
- [ ] **W140.05** [master:30.05] Register complete CTest suite
- [ ] **W140.06** [master:30.06] Retain JUnit and failure logs
- [ ] **W140.07** [master:30.07] Enumerate linked native symbols
- [ ] **W140.08** [master:30.08] Identify reachable no-op stubs
- [ ] **W140.09** [master:30.09] Replace production placeholders
- [ ] **W140.10** [master:30.10] Exclude archived reference objects
- [ ] **W140.11** [master:30.11] Inventory runtime dependencies
- [ ] **W140.12** [master:30.12] Build portable artifact
- [ ] **W140.13** [master:30.13] Generate artifact SHA-256 manifest
- [ ] **W140.14** [master:30.14] Perform clean checkout smoke
- [ ] **W140.15** [master:30.15] Block promotion on missing evidence

**Acceptance:** source-backed regression and exact SHA-bound runtime/GUI/hardware evidence where required; a checkbox without receipt is not PASS.
