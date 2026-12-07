# Wave 16 — batches 101–120: close integrated source and collect physical evidence

Production checkpoint `9509199ad29496fe2cba2770cb5920da7ff97540`. 10 primary and 10 kicker batches, 15 canonical IDs each; these are **300 actions against the existing 465 master requirements**, not new unique requirements or completed implementations. Prior rotations already cover all master IDs. Select five ledgers per batch, three items per ledger, rotate the omitted ledger. Prioritize the tail of each master batch (acceptance and failure handling) rather than another architecture expansion. Do not waive any requirement outside this slice.

## Concrete integration changes this wave

- PR #186: reconciliation `17d5e299e20ab8bc4859cbfd879c29c0f1ce9483` preserved 32 upstream commits and all existing test targets. After four implementation/test blobs landed identically upstream, reconciliation `9616619c4fd0c199d48dab3b216c284c5a5d096d` retains only missing portable CTest registration. No force push. CI was queued; do not report passing multi-GPU acceptance without results.
- PR #190: source-level original launcher exists; remaining comment-aware regression and actual interactive Windows window/clean exit acceptance must be checked. Static tests are not GUI acceptance.
- PR #188: inspect latest base and keep out-of-core rollback unique changes, run its existing regression.
- PR #197: review unique streaming/provenance changes rather than duplicate tokenizer fixes in #179/#181. Reconcile #191 routing and #193 architecture as applicable. Never merge stale branches blindly.

## Execution protocol

Every item requires an active implementation/use-site audit, applicable positive and negative tests, exact-source receipt and physical GPU/model/GUI evidence where relevant. Mark FAIL/BLOCKED explicitly. No checkbox is checked by the creation of this document. Use the [465-target master](./31_batch_465_target_ledger_20261207.md), [36-subsystem definition](./36_subsystem_backend_definition_of_done_20261207.md), and [48-obligation Beaconism/backend matrix](./complete_ide_subsystem_and_backend_exit_matrix_20261207.md). This is a rotating execution queue, not an increase in unique requirement count.

- REAP / REAPSELF: 51 actions
- Deep2 / native compute: 51 actions
- Beaconism / residency: 51 actions
- Original architecture / runtime: 51 actions
- Expanded IDE / tools: 48 actions
- Production release / services: 48 actions

## Batch 101 — Primary (15 actions)

### REAP / REAPSELF

- [ ] **10.13** Reduce decoded host staging — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **10.14** Verify GPU lease handoff — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **10.15** Publish full-parity entropy receipt — inspect implementation, execute applicable test, attach exact-source evidence.

### Deep2 / native compute

- [ ] **02.13** Sustain dual-GPU decoding without fallback — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **02.14** Measure decode TPS and memory at fixed SHA — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **02.15** Issue R19/R20 native runtime acceptance receipts — inspect implementation, execute applicable test, attach exact-source evidence.

### Beaconism / residency

- [ ] **03.13** Prove no memoryless host-to-GPU spill — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **03.14** Stress concurrent session acquire/release — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **03.15** Certify live R9700/RX7800XT memory bounds — inspect implementation, execute applicable test, attach exact-source evidence.

### Original architecture / runtime

- [ ] **04.13** Verify CPU/GPU architecture parity — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **04.14** Test source-independent runtime reload — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **04.15** Produce original architecture runtime certificate — inspect implementation, execute applicable test, attach exact-source evidence.

### Production release / services

- [ ] **06.13** Perform clean-machine installer smoke — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **06.14** Freeze signed release manifest and hashes — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **06.15** Publish only after all mandatory gates PASS — inspect implementation, execute applicable test, attach exact-source evidence.

## Batch 102 — Primary (15 actions)

### REAP / REAPSELF

- [ ] **01.13** Verify package identity and L2 checksums — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **01.14** Connect device-resident reconstruction to consumers — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **01.15** Produce reproducible standalone REAPSELF certificate — inspect implementation, execute applicable test, attach exact-source evidence.

### Deep2 / native compute

- [ ] **08.13** Test cancellation mid-scan — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **08.14** Measure SSM throughput — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **08.15** Publish SSM GPU certificate — inspect implementation, execute applicable test, attach exact-source evidence.

### Beaconism / residency

- [ ] **11.13** Measure dual-GPU throughput — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **11.14** Measure transfer overhead — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **11.15** Issue dual-GPU acceptance receipt — inspect implementation, execute applicable test, attach exact-source evidence.

### Original architecture / runtime

- [ ] **25.13** Handle unsupported target explicitly — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **25.14** Test real representative workload — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **25.15** Publish emulator certificate — inspect implementation, execute applicable test, attach exact-source evidence.

### Expanded IDE / tools

- [ ] **05.13** Connect ScreenPilot vision inference — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **05.14** Run repeated IDE cold-start and shutdown — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **05.15** Certify editor+AI+agent E2E workflow — inspect implementation, execute applicable test, attach exact-source evidence.

## Batch 103 — Primary (15 actions)

### Deep2 / native compute

- [ ] **09.13** Compare original/reduced coherent generation — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **09.14** Run 1K-token MoE endurance — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **09.15** Publish device-loss-free MoE receipt — inspect implementation, execute applicable test, attach exact-source evidence.

### Beaconism / residency

- [ ] **13.13** Compare GPU/CPU cache parity — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **13.14** Stress 1000 session reuses — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **13.15** Publish KV lifecycle receipt — inspect implementation, execute applicable test, attach exact-source evidence.

### Original architecture / runtime

- [ ] **14.13** Test troublesome model templates — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **14.14** Run long Unicode generation — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **14.15** Publish tokenizer acceptance — inspect implementation, execute applicable test, attach exact-source evidence.

### Expanded IDE / tools

- [ ] **19.13** Restart debug session — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **19.14** Clean stale debug resources — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **19.15** Publish DAP integration receipt — inspect implementation, execute applicable test, attach exact-source evidence.

### Production release / services

- [ ] **30.13** Generate artifact SHA-256 manifest — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **30.14** Perform clean checkout smoke — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **30.15** Block promotion on missing evidence — inspect implementation, execute applicable test, attach exact-source evidence.

## Batch 104 — Primary (15 actions)

### REAP / REAPSELF

- [ ] **24.13** Prove exact reconstruction where promised — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **24.14** Test memory-bounded ROM decode — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **24.15** Publish ROM certification — inspect implementation, execute applicable test, attach exact-source evidence.

### Beaconism / residency

- [ ] **27.13** Exercise concurrent patch attempts — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **27.14** Remove archived no-op patch symbols — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **27.15** Publish patch correctness receipt — inspect implementation, execute applicable test, attach exact-source evidence.

### Original architecture / runtime

- [ ] **29.13** Detect embedded secrets — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **29.14** Validate dependency provenance — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **29.15** Publish config and security receipts — inspect implementation, execute applicable test, attach exact-source evidence.

### Expanded IDE / tools

- [ ] **20.13** Reopen terminal session — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **20.14** Stress repeated command execution — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **20.15** Publish terminal acceptance — inspect implementation, execute applicable test, attach exact-source evidence.

### Production release / services

- [ ] **31.13** Run cancellation/device-loss storm — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **31.14** Verify source-bound all-green receipts — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **31.15** Freeze signed production certificate — inspect implementation, execute applicable test, attach exact-source evidence.

## Batch 105 — Primary (15 actions)

### REAP / REAPSELF

- [ ] **26.13** Handle clean unload — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **26.14** Recover from bad package — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **26.15** Publish loader support matrix — inspect implementation, execute applicable test, attach exact-source evidence.

### Deep2 / native compute

- [ ] **07.13** Test async fence completion — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **07.14** Benchmark warm/cold GPU decode — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **07.15** Publish Q4/Q6 GPU parity receipt — inspect implementation, execute applicable test, attach exact-source evidence.

### Original architecture / runtime

- [ ] **04.10** Connect native emulator execution — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **04.11** Verify MASM symbol ownership — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **04.12** Connect GPU tensor consumption — inspect implementation, execute applicable test, attach exact-source evidence.

### Expanded IDE / tools

- [ ] **22.13** Cancel in-progress action — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **22.14** Stress see-reason-act loop — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **22.15** Publish visual inference E2E receipt — inspect implementation, execute applicable test, attach exact-source evidence.

### Production release / services

- [ ] **16.13** Handle request timeouts — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **16.14** Run sustained 100-client test — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **16.15** Publish server compatibility receipt — inspect implementation, execute applicable test, attach exact-source evidence.

## Batch 106 — Primary (15 actions)

### REAP / REAPSELF

- [ ] **10.10** Compare all entropy blocks to CPU — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **10.11** Investigate historical 563/566 failures — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **10.12** Prohibit silent CPU fallback in certified path — inspect implementation, execute applicable test, attach exact-source evidence.

### Deep2 / native compute

- [ ] **12.13** Detect nonfinite logits — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **12.14** Check CPU fallback ownership — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **12.15** Publish scalar reference hash — inspect implementation, execute applicable test, attach exact-source evidence.

### Beaconism / residency

- [ ] **03.10** Reject device-unsafe placement after quarantine — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **03.11** Recover only drained device generations — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **03.12** Track cross-GPU ownership and transfers — inspect implementation, execute applicable test, attach exact-source evidence.

### Expanded IDE / tools

- [ ] **18.13** Test repeated tool-failure recovery — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **18.14** Benchmark cold and warm runs — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **18.15** Publish agent reliability receipt — inspect implementation, execute applicable test, attach exact-source evidence.

### Production release / services

- [ ] **17.13** Integrate agent execution — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **17.14** Record provider fallback reason — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **17.15** Publish Colibri E2E receipt — inspect implementation, execute applicable test, attach exact-source evidence.

## Batch 107 — Primary (15 actions)

### REAP / REAPSELF

- [ ] **01.10** Bound transient scratch workspace — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **01.11** Enforce host-only Beaconism admission in memoryless mode — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **01.12** Release generation-qualified reservations on every exit — inspect implementation, execute applicable test, attach exact-source evidence.

### Deep2 / native compute

- [ ] **15.13** Compare Vulkan logits — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **15.14** Record per-family limitations — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **15.15** Publish architecture support matrix — inspect implementation, execute applicable test, attach exact-source evidence.

### Beaconism / residency

- [ ] **11.10** Rebalance after device loss — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **11.11** Verify single-GPU fallback quality — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **11.12** Run concurrent agent decode — inspect implementation, execute applicable test, attach exact-source evidence.

### Original architecture / runtime

- [ ] **25.10** Connect DAP debugger — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **25.11** Connect IDE view — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **25.12** Integrate ROM model loader — inspect implementation, execute applicable test, attach exact-source evidence.

### Production release / services

- [ ] **06.10** Build independently reproducible package — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **06.11** Inventory shipping binary dependencies — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **06.12** Capture dual-GPU hardware receipts — inspect implementation, execute applicable test, attach exact-source evidence.

## Batch 108 — Primary (15 actions)

### REAP / REAPSELF

- [ ] **24.10** Connect REAPSELF records — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **24.11** Connect Deep2 runtime — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **24.12** Support format migration — inspect implementation, execute applicable test, attach exact-source evidence.

### Deep2 / native compute

- [ ] **02.10** Enable safe native Vulkan MoE routing — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **02.11** Prove persistent KV read/write ownership — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **02.12** Verify multistep prefill-to-decode parity — inspect implementation, execute applicable test, attach exact-source evidence.

### Beaconism / residency

- [ ] **13.10** Verify truncated-context policy — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **13.11** Verify dual-GPU KV owner — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **13.12** Test 100K-token metadata bounds — inspect implementation, execute applicable test, attach exact-source evidence.

### Original architecture / runtime

- [ ] **14.10** Prevent duplicate streamed bytes — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **14.11** Verify server/client stream agreement — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **14.12** Compare reference token IDs — inspect implementation, execute applicable test, attach exact-source evidence.

### Expanded IDE / tools

- [ ] **21.13** Observe WebView dependency packaging — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **21.14** Test repeated open/close — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **21.15** Publish browser acceptance — inspect implementation, execute applicable test, attach exact-source evidence.

## Batch 109 — Primary (15 actions)

### Deep2 / native compute

- [ ] **08.10** Synchronize SSM buffers with KV path — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **08.11** Compare CPU and GPU SSM outputs — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **08.12** Test two concurrent SSM sessions — inspect implementation, execute applicable test, attach exact-source evidence.

### Beaconism / residency

- [ ] **27.10** Invalidate GPU residency — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **27.11** Coordinate active requests — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **27.12** Reject stale model identity — inspect implementation, execute applicable test, attach exact-source evidence.

### Original architecture / runtime

- [ ] **29.10** Verify nonce uniqueness — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **29.11** Verify key lifecycle — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **29.12** Reject tampered encrypted package — inspect implementation, execute applicable test, attach exact-source evidence.

### Expanded IDE / tools

- [ ] **23.13** Test Windows runtime lifecycle — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **23.14** Package required components — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **23.15** Publish Sunshine acceptance — inspect implementation, execute applicable test, attach exact-source evidence.

### Production release / services

- [ ] **30.10** Exclude archived reference objects — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **30.11** Inventory runtime dependencies — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **30.12** Build portable artifact — inspect implementation, execute applicable test, attach exact-source evidence.

## Batch 110 — Primary (15 actions)

### REAP / REAPSELF

- [ ] **26.10** Request residency admission — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **26.11** Report progress — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **26.12** Support cancellation — inspect implementation, execute applicable test, attach exact-source evidence.

### Beaconism / residency

- [ ] **03.07** Verify reentrant observer callbacks — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **03.08** Account RAM alignment and mapped bytes — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **03.09** Account external GPU reservations — inspect implementation, execute applicable test, attach exact-source evidence.

### Original architecture / runtime

- [ ] **04.07** Exclude archived linker stubs — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **04.08** Validate model architecture metadata — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **04.09** Connect canonical REAP ROM loader — inspect implementation, execute applicable test, attach exact-source evidence.

### Expanded IDE / tools

- [ ] **28.13** Expose agent tool safely — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **28.14** Test 100 repeated syntheses — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **28.15** Publish TTS acceptance — inspect implementation, execute applicable test, attach exact-source evidence.

### Production release / services

- [ ] **31.10** Run R9700-only endurance — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **31.11** Run RX7800XT-only endurance — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **31.12** Run dual-GPU endurance — inspect implementation, execute applicable test, attach exact-source evidence.

## Batch 111 — Kicker (15 actions)

### REAP / REAPSELF

- [ ] **10.07** Validate GPU block offsets — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **10.08** Reject truncated block transfer — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **10.09** Handle GPU decoder cancellation — inspect implementation, execute applicable test, attach exact-source evidence.

### Deep2 / native compute

- [ ] **09.10** Free stale command buffers — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **09.11** Recompute state after fallback — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **09.12** Test 24/128 expert reduction semantics — inspect implementation, execute applicable test, attach exact-source evidence.

### Original architecture / runtime

- [ ] **25.07** Validate resource bounds — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **25.08** Test deterministic execution — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **25.09** Expose step/run/pause API — inspect implementation, execute applicable test, attach exact-source evidence.

### Expanded IDE / tools

- [ ] **05.10** Verify model selector and backend discovery — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **05.11** Verify agent tool permissions and cancellation — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **05.12** Connect Sunshine lifecycle to IDE — inspect implementation, execute applicable test, attach exact-source evidence.

### Production release / services

- [ ] **16.10** Provide model load/unload feedback — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **16.11** Enforce authentication on exposed ports — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **16.12** Validate tool-call responses — inspect implementation, execute applicable test, attach exact-source evidence.

## Batch 112 — Kicker (15 actions)

### REAP / REAPSELF

- [ ] **01.07** Prove range-entropy decoder exactness — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **01.08** Verify GPU Fenwick decoder against CPU on every record — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **01.09** Reject corrupt record before output publication — inspect implementation, execute applicable test, attach exact-source evidence.

### Deep2 / native compute

- [ ] **07.10** Isolate first divergent reduction op — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **07.11** Validate accumulator precision — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **07.12** Test descriptor lifetime across dispatch — inspect implementation, execute applicable test, attach exact-source evidence.

### Beaconism / residency

- [ ] **11.07** Track command-buffer ownership — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **11.08** Test draft/target split — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **11.09** Test device-specific quarantine — inspect implementation, execute applicable test, attach exact-source evidence.

### Expanded IDE / tools

- [ ] **19.10** Inspect variables and threads — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **19.11** Capture debugger stdout/stderr — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **19.12** Propagate target exit status — inspect implementation, execute applicable test, attach exact-source evidence.

### Production release / services

- [ ] **17.10** Enforce timeout — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **17.11** Prevent duplicate emitted tokens — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **17.12** Expose provider health to UI — inspect implementation, execute applicable test, attach exact-source evidence.

## Batch 113 — Kicker (15 actions)

### REAP / REAPSELF

- [ ] **24.07** Reject corrupt ROM input — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **24.08** Support stream-only ROM loader — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **24.09** Map ROM architecture — inspect implementation, execute applicable test, attach exact-source evidence.

### Deep2 / native compute

- [ ] **12.10** Verify entropy decode reference — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **12.11** Verify tokenizer encode/decode — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **12.12** Measure thread scaling — inspect implementation, execute applicable test, attach exact-source evidence.

### Beaconism / residency

- [ ] **13.07** Test cache layout across GQA heads — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **13.08** Handle cancellation cleanup — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **13.09** Handle unload/reload cleanup — inspect implementation, execute applicable test, attach exact-source evidence.

### Original architecture / runtime

- [ ] **14.07** Reject invalid continuation bytes — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **14.08** Handle cancellation mid-codepoint — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **14.09** Apply EOS and stop sequences — inspect implementation, execute applicable test, attach exact-source evidence.

### Production release / services

- [ ] **06.07** Build Win32 native Release cleanly — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **06.08** Build Linux reference closure targets — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **06.09** Detect unresolved symbols and no-op stubs — inspect implementation, execute applicable test, attach exact-source evidence.

## Batch 114 — Kicker (15 actions)

### REAP / REAPSELF

- [ ] **26.07** Validate tokenizer compatibility — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **26.08** Determine architecture — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **26.09** Choose CPU/Vulkan backend — inspect implementation, execute applicable test, attach exact-source evidence.

### Deep2 / native compute

- [ ] **15.10** Reject unsupported metadata explicitly — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **15.11** Load known reference prompts — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **15.12** Compare CPU logits — inspect implementation, execute applicable test, attach exact-source evidence.

### Beaconism / residency

- [ ] **27.07** Reconstruct immutable base — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **27.08** Avoid patch ordering drift — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **27.09** Invalidate CPU cache — inspect implementation, execute applicable test, attach exact-source evidence.

### Original architecture / runtime

- [ ] **29.07** Validate server endpoints — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **29.08** Migrate old configuration — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **29.09** Inventory Carmilla cipher algorithm — inspect implementation, execute applicable test, attach exact-source evidence.

### Expanded IDE / tools

- [ ] **20.10** Terminate orphan child — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **20.11** Resize terminal viewport — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **20.12** Select shell profile — inspect implementation, execute applicable test, attach exact-source evidence.

## Batch 115 — Kicker (15 actions)

### Deep2 / native compute

- [ ] **02.07** Complete SSM causal convolution — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **02.08** Complete SSM recurrent update — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **02.09** Complete gated attention parity — inspect implementation, execute applicable test, attach exact-source evidence.

### Beaconism / residency

- [ ] **03.04** Preserve pinned residency through eviction — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **03.05** Bound prefetch queue and cancellation — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **03.06** Drain shutdown futures before destruction — inspect implementation, execute applicable test, attach exact-source evidence.

### Original architecture / runtime

- [ ] **04.04** Check patch toggle and removal rollback — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **04.05** Bound base-plus-patch-plus-staging memory — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **04.06** Resolve real native backend entrypoints — inspect implementation, execute applicable test, attach exact-source evidence.

### Expanded IDE / tools

- [ ] **22.10** Plan bounded actions — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **22.11** Validate mouse coordinates — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **22.12** Validate keyboard action policy — inspect implementation, execute applicable test, attach exact-source evidence.

### Production release / services

- [ ] **30.07** Enumerate linked native symbols — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **30.08** Identify reachable no-op stubs — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **30.09** Replace production placeholders — inspect implementation, execute applicable test, attach exact-source evidence.

## Batch 116 — Kicker (15 actions)

### REAP / REAPSELF

- [ ] **10.04** Verify initial range-code bytes — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **10.05** Verify cumulative model lookup — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **10.06** Verify bitstream termination — inspect implementation, execute applicable test, attach exact-source evidence.

### Beaconism / residency

- [ ] **11.04** Avoid duplicate tensor uploads — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **11.05** Bind KV buffers to owning device — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **11.06** Synchronize cross-device transfers — inspect implementation, execute applicable test, attach exact-source evidence.

### Original architecture / runtime

- [ ] **25.04** Implement CPU/device register abstraction — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **25.05** Decode valid instructions — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **25.06** Trap invalid instructions — inspect implementation, execute applicable test, attach exact-source evidence.

### Expanded IDE / tools

- [ ] **18.10** Prevent stale result reuse — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **18.11** Support workspace file operations — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **18.12** Support browser and debugger tools — inspect implementation, execute applicable test, attach exact-source evidence.

### Production release / services

- [ ] **31.07** Record GPU submissions per token — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **31.08** Measure cache hit ratio — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **31.09** Measure reconstruction throughput — inspect implementation, execute applicable test, attach exact-source evidence.

## Batch 117 — Kicker (15 actions)

### REAP / REAPSELF

- [ ] **01.04** Confirm DICTIONARY reference bounds — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **01.05** Confirm BITPACK and DELTA parity — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **01.06** Confirm RLE and LZ parity — inspect implementation, execute applicable test, attach exact-source evidence.

### Deep2 / native compute

- [ ] **08.07** Reject state dimension overflow — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **08.08** Support chunked prefill — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **08.09** Support token-by-token decode — inspect implementation, execute applicable test, attach exact-source evidence.

### Original architecture / runtime

- [ ] **14.04** Handle Harmony and plain templates — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **14.05** Verify token-to-byte decode — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **14.06** Handle split UTF-8 sequences — inspect implementation, execute applicable test, attach exact-source evidence.

### Expanded IDE / tools

- [ ] **21.10** Dispose navigation callbacks — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **21.11** Isolate browser sessions — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **21.12** Invoke browser agent tool — inspect implementation, execute applicable test, attach exact-source evidence.

### Production release / services

- [ ] **16.07** Enforce concurrent request admission — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **16.08** Reject oversized payloads — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **16.09** Bound worker threads — inspect implementation, execute applicable test, attach exact-source evidence.

## Batch 118 — Kicker (15 actions)

### REAP / REAPSELF

- [ ] **24.04** Preserve reconstruction metadata — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **24.05** Validate physical offsets — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **24.06** Verify ROM manifest checksum — inspect implementation, execute applicable test, attach exact-source evidence.

### Deep2 / native compute

- [ ] **09.07** Synchronize expert output reduction — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **09.08** Recover from injected device loss — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **09.09** Quarantine only failing GPU — inspect implementation, execute applicable test, attach exact-source evidence.

### Beaconism / residency

- [ ] **13.04** Validate prefill-to-decode handoff — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **13.05** Test per-token KV append — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **13.06** Test attention over cached keys — inspect implementation, execute applicable test, attach exact-source evidence.

### Expanded IDE / tools

- [ ] **23.10** Handle reconnect — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **23.11** Handle display resolution change — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **23.12** Handle encoder failure — inspect implementation, execute applicable test, attach exact-source evidence.

### Production release / services

- [ ] **17.07** Handle malformed JSON chunks — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **17.08** Cancel in-flight request — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **17.09** Reconnect after transport loss — inspect implementation, execute applicable test, attach exact-source evidence.

## Batch 119 — Kicker (15 actions)

### REAP / REAPSELF

- [ ] **26.04** Select REAPSELF package — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **26.05** Select ROM image — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **26.06** Validate container metadata — inspect implementation, execute applicable test, attach exact-source evidence.

### Deep2 / native compute

- [ ] **07.07** Bound shader dispatch dimensions — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **07.08** Reject zero-size dispatch — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **07.09** Test 5632-to-32000 lm_head geometry — inspect implementation, execute applicable test, attach exact-source evidence.

### Beaconism / residency

- [ ] **27.04** Bound patch allocation — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **27.05** Apply patch transactionally — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **27.06** Rollback after read failure — inspect implementation, execute applicable test, attach exact-source evidence.

### Original architecture / runtime

- [ ] **29.04** Apply CLI precedence — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **29.05** Reject invalid GPU selection — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **29.06** Validate model paths — inspect implementation, execute applicable test, attach exact-source evidence.

### Production release / services

- [ ] **06.04** Check artifact length, checksum and mutation — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **06.05** Preserve failed-job logs — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **06.06** Generate CTest JUnit artifacts — inspect implementation, execute applicable test, attach exact-source evidence.

## Batch 120 — Kicker (15 actions)

### REAP / REAPSELF

- [ ] **10.01** Freeze CPU range-coder golden vectors — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **10.02** Validate Fenwick update arithmetic — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **10.03** Match Fenwick rescale threshold — inspect implementation, execute applicable test, attach exact-source evidence.

### Deep2 / native compute

- [ ] **12.07** Verify RoPE positions — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **12.08** Verify MoE router and expert GEMV — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **12.09** Verify SSM state updates — inspect implementation, execute applicable test, attach exact-source evidence.

### Beaconism / residency

- [ ] **03.01** Enforce generation-qualified admission/release — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **03.02** Reject stale/double lease release — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **03.03** Coalesce same-tensor concurrent acquisitions — inspect implementation, execute applicable test, attach exact-source evidence.

### Original architecture / runtime

- [ ] **04.01** Use actual immutable file-backed tensor bytes — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **04.02** Enforce transactional patch publication — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **04.03** Reconstruct base before patch reapply — inspect implementation, execute applicable test, attach exact-source evidence.

### Expanded IDE / tools

- [ ] **28.10** Recover after TTS failure — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **28.11** Release audio buffers — inspect implementation, execute applicable test, attach exact-source evidence.
- [ ] **28.12** Expose IDE UI control — inspect implementation, execute applicable test, attach exact-source evidence.
