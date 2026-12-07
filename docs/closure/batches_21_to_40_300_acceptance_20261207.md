# RawrXD — Batches 21–40 execution slice (20 × 15 = 300 acceptance targets)

This is a **source-faithful execution inventory** derived from the user's December 7, 2026 Batch 21–40 plan. It is **not 300 completed source implementations**. Each checkbox requires source code, integration, regression, and when relevant physical Windows/AMD evidence at the same immutable SHA before marking complete.

The existing [31-batch/465-target ledger](./31_batch_465_target_ledger_20261207.md) remains the master definition of done. Many tasks here **overlap** prior work; do not add 300 to 465 or count a repeated requirement twice without a formal crosswalk. Batches 21–30 are the **10 primary** batches; 31–40 are the **10 kicker** batches.

Critical integration dependencies: inspect #151 and #173; reconcile #165/#166/#177 without clobbering residency changes; reconcile original launchers #164/#175; treat #172 as hybrid/REAP prerequisites; use #169 source-bound validator only on a frozen integration SHA. All items below begin unchecked until evidence is verified.

## Six-ledger 3/15 priority coverage

| Ledger | Three priority targets from this slice |
| --- | --- |
| REAPSELF | B23-09 Fenwick state parity; B32-13 package-only boot; B32-14 coherent generation |
| Deep2 | B24-01 token-0 parity; B24-11 recurrent/SSM parity; B24-15 tolerance certificate |
| Beaconism | B22-01 shutdown admission closure; B25-01 aggregate RAM accounting; B31-08 cross-package isolation |
| Original architecture | B27-02 recurrent witness; B27-13 decode-site witness; B27-15 architecture certificate |
| Expanded IDE | B26-14 clean-install native launch; B28-14 AI edit; B28-15 editor-to-debugger E2E |
| Production release | B30-03 source SHA; B30-13 CI evidence validation; B40-15 release authority |

## Batch 21 — Merge serialization

- [ ] **B21-01** Inventory every open closure PR
- [ ] **B21-02** Record each PR base SHA
- [ ] **B21-03** Record each PR head SHA
- [ ] **B21-04** Compute changed-file intersections
- [ ] **B21-05** Compute Deep2 intersections
- [ ] **B21-06** Compute Beaconism intersections
- [ ] **B21-07** Compute REAPSELF intersections
- [ ] **B21-08** Compute launcher intersections
- [ ] **B21-09** Identify already-upstream changes
- [ ] **B21-10** Drop duplicate work
- [ ] **B21-11** Rebase or reconcile PR #172
- [ ] **B21-12** Integrate PR #173 diagnostics
- [ ] **B21-13** Reconcile PRs #165/#166 Beaconism changes
- [ ] **B21-14** Reconcile PR #164 launcher
- [ ] **B21-15** Freeze new integration SHA

## Batch 22 — Beaconism shutdown

- [ ] **B22-01** Close admission before drain
- [ ] **B22-02** Reject new AcquireAsync during final shutdown
- [ ] **B22-03** Drain outstanding acquires
- [ ] **B22-04** Drain outstanding prefetch
- [ ] **B22-05** Release outstanding promises
- [ ] **B22-06** Guarantee worker termination
- [ ] **B22-07** Prevent resurrection after destruction
- [ ] **B22-08** Epoch-invalidate old workers
- [ ] **B22-09** Verify reset reopening semantics
- [ ] **B22-10** Verify blocked shutdown semantics
- [ ] **B22-11** Verify active-lease shutdown
- [ ] **B22-12** Verify cancellation during shutdown
- [ ] **B22-13** Verify unload during shutdown
- [ ] **B22-14** Run 1,000 shutdown cycles
- [ ] **B22-15** Verify zero leaked workers or leases

## Batch 23 — REAPSELF entropy GPU

- [ ] **B23-01** Compile shader from current source
- [ ] **B23-02** Require glslc
- [ ] **B23-03** Verify SPIR-V hash
- [ ] **B23-04** Verify descriptor ABI
- [ ] **B23-05** Verify push constants
- [ ] **B23-06** Verify GPU completion status write
- [ ] **B23-07** Verify CPU completion status read
- [ ] **B23-08** Verify entropy state parity
- [ ] **B23-09** Verify Fenwick state parity
- [ ] **B23-10** Verify decoded-byte parity
- [ ] **B23-11** Verify malformed-stream failure parity
- [ ] **B23-12** Verify multi-block parity
- [ ] **B23-13** Verify asynchronous decode
- [ ] **B23-14** Certify zero CPU correctness fallback
- [ ] **B23-15** Obtain R9700 physical entropy certificate

## Batch 24 — Deep2 numerical parity

- [ ] **B24-01** Compare token-0 logits
- [ ] **B24-02** Compare token-1 logits
- [ ] **B24-03** Compare 32-token logits
- [ ] **B24-04** Compare prefill hidden state
- [ ] **B24-05** Compare decode hidden state
- [ ] **B24-06** Compare attention
- [ ] **B24-07** Compare GQA
- [ ] **B24-08** Compare KV
- [ ] **B24-09** Compare FFN
- [ ] **B24-10** Compare MoE router
- [ ] **B24-11** Compare recurrent/SSM
- [ ] **B24-12** Compare final normalization
- [ ] **B24-13** Compare output projection
- [ ] **B24-14** Compare argmax sequence
- [ ] **B24-15** Issue tolerance-bound certificate

## Batch 25 — Beaconism aggregate retirement

- [ ] **B25-01** Validate aggregate RAM retirement
- [ ] **B25-02** Validate aggregate VRAM retirement
- [ ] **B25-03** Validate per-device retirement
- [ ] **B25-04** Validate shared residency
- [ ] **B25-05** Validate refcount retirement
- [ ] **B25-06** Validate pinned residency
- [ ] **B25-07** Validate failed-admission rollback
- [ ] **B25-08** Validate idle retirement
- [ ] **B25-09** Validate partial retirement
- [ ] **B25-10** Validate model-unload retirement
- [ ] **B25-11** Validate device-loss retirement
- [ ] **B25-12** Validate quarantine retirement
- [ ] **B25-13** Reject counter overflow
- [ ] **B25-14** Reject counter underflow
- [ ] **B25-15** Confirm baseline accounting after stress

## Batch 26 — Original launcher final restoration

- [ ] **B26-01** Verify canonical STARTUP entry
- [ ] **B26-02** Verify historical batch launcher
- [ ] **B26-03** Verify historical PowerShell launcher
- [ ] **B26-04** Verify canonical CMD launcher
- [ ] **B26-05** Verify Release-specific selection
- [ ] **B26-06** Reject stale Debug candidate
- [ ] **B26-07** Reject wrong architecture
- [ ] **B26-08** Verify actual PE
- [ ] **B26-09** Verify actual child process
- [ ] **B26-10** Bind actual RawrXD binary hash
- [ ] **B26-11** Observe native window
- [ ] **B26-12** Verify clean window close
- [ ] **B26-13** Verify child exit propagation
- [ ] **B26-14** Verify clean-installation launch
- [ ] **B26-15** Certify original launcher

## Batch 27 — Hybrid architecture

- [ ] **B27-01** Verify attention witness
- [ ] **B27-02** Verify recurrent witness
- [ ] **B27-03** Verify finite recurrent state
- [ ] **B27-04** Verify nonempty recurrent state
- [ ] **B27-05** Verify SSM witness source
- [ ] **B27-06** Verify hybrid architecture routing
- [ ] **B27-07** Verify attention-only architecture
- [ ] **B27-08** Verify recurrent-only architecture
- [ ] **B27-09** Verify hybrid architecture
- [ ] **B27-10** Reject invalid witness
- [ ] **B27-11** Reject stale witness
- [ ] **B27-12** Verify model-switch witness reset
- [ ] **B27-13** Verify decode-site witness propagation
- [ ] **B27-14** Execute representative hybrid model
- [ ] **B27-15** Issue architecture certificate

## Batch 28 — Expanded IDE functional pass

- [ ] **B28-01** Exercise editor
- [ ] **B28-02** Exercise project explorer
- [ ] **B28-03** Exercise terminal
- [ ] **B28-04** Exercise build
- [ ] **B28-05** Exercise diagnostics
- [ ] **B28-06** Exercise DAP launch
- [ ] **B28-07** Exercise breakpoint
- [ ] **B28-08** Exercise pause
- [ ] **B28-09** Exercise step
- [ ] **B28-10** Exercise continue
- [ ] **B28-11** Exercise variables
- [ ] **B28-12** Exercise browser
- [ ] **B28-13** Exercise AI chat
- [ ] **B28-14** Exercise AI edit
- [ ] **B28-15** Certify AI to edit to compile to debug end-to-end

## Batch 29 — AMD dual-GPU

- [ ] **B29-01** Enumerate R9700
- [ ] **B29-02** Enumerate RX 7800 XT
- [ ] **B29-03** Verify persistent device IDs
- [ ] **B29-04** Independently infer on R9700
- [ ] **B29-05** Independently infer on RX 7800 XT
- [ ] **B29-06** Verify split layers
- [ ] **B29-07** Verify tensor placement
- [ ] **B29-08** Verify cross-device synchronization
- [ ] **B29-09** Verify shared model lifecycle
- [ ] **B29-10** Measure R9700 VRAM pressure
- [ ] **B29-11** Measure RX 7800 XT VRAM pressure
- [ ] **B29-12** Test R9700 device loss
- [ ] **B29-13** Test RX 7800 XT device loss
- [ ] **B29-14** Verify fallback/recovery
- [ ] **B29-15** Certify sustained dual-GPU generation

## Batch 30 — Evidence authority

- [ ] **B30-01** Enumerate all master targets
- [ ] **B30-02** Enforce unique target IDs
- [ ] **B30-03** Require source SHA
- [ ] **B30-04** Require binary SHA
- [ ] **B30-05** Require test receipt
- [ ] **B30-06** Require hardware identity where applicable
- [ ] **B30-07** Reject stale receipts
- [ ] **B30-08** Reject mixed SHAs
- [ ] **B30-09** Reject duplicate evidence
- [ ] **B30-10** Reject missing artifacts
- [ ] **B30-11** Reject malformed evidence
- [ ] **B30-12** Distinguish source/test/hardware certification
- [ ] **B30-13** Execute CI validator
- [ ] **B30-14** Produce immutable release manifest
- [ ] **B30-15** Block promotion until all required targets pass

## Batch 31 — Beaconism prediction

- [ ] **B31-01** Test cold prediction
- [ ] **B31-02** Test warm prediction
- [ ] **B31-03** Test sequence prediction
- [ ] **B31-04** Test package reset
- [ ] **B31-05** Test model reset
- [ ] **B31-06** Test session reset
- [ ] **B31-07** Test user-requested memoryless reset
- [ ] **B31-08** Prevent cross-package contamination
- [ ] **B31-09** Prevent cross-model contamination
- [ ] **B31-10** Bound predictor RAM
- [ ] **B31-11** Verify prediction invalidation
- [ ] **B31-12** Verify eviction interaction
- [ ] **B31-13** Verify multi-GPU prediction
- [ ] **B31-14** Record prediction telemetry
- [ ] **B31-15** Certify prediction accuracy and performance

## Batch 32 — REAPSELF reconstruction

- [ ] **B32-01** Validate package header
- [ ] **B32-02** Validate tensor directory
- [ ] **B32-03** Validate metadata
- [ ] **B32-04** Validate quantization metadata
- [ ] **B32-05** Validate dictionary references
- [ ] **B32-06** Validate entropy payload
- [ ] **B32-07** Validate tensor order
- [ ] **B32-08** Validate tensor dimensions
- [ ] **B32-09** Validate tensor byte counts
- [ ] **B32-10** Validate tokenizer assets
- [ ] **B32-11** Validate architecture metadata
- [ ] **B32-12** Verify reconstruction determinism
- [ ] **B32-13** Boot model using package only
- [ ] **B32-14** Verify coherent generation
- [ ] **B32-15** Issue byte-exact and semantic certificate

## Batch 33 — Deep2 SSM/Mamba

- [ ] **B33-01** Implement input projection
- [ ] **B33-02** Implement causal depthwise conv1d
- [ ] **B33-03** Implement state update
- [ ] **B33-04** Implement gating
- [ ] **B33-05** Implement output projection
- [ ] **B33-06** Verify CPU reference
- [ ] **B33-07** Implement Vulkan convolution kernel
- [ ] **B33-08** Implement Vulkan state kernel
- [ ] **B33-09** Verify multi-token state
- [ ] **B33-10** Verify state reset
- [ ] **B33-11** Verify cancellation
- [ ] **B33-12** Verify model reload
- [ ] **B33-13** Verify long sequence
- [ ] **B33-14** Verify CPU/GPU parity
- [ ] **B33-15** Remove SSM CPU fallback from certified mode

## Batch 34 — Deep2 MoE

- [ ] **B34-01** Compare router logits
- [ ] **B34-02** Verify top-K
- [ ] **B34-03** Verify expert indices
- [ ] **B34-04** Verify expert weights
- [ ] **B34-05** Verify expert residency
- [ ] **B34-06** Verify expert GEMV
- [ ] **B34-07** Verify expert aggregation
- [ ] **B34-08** Verify CPU parity
- [ ] **B34-09** Execute on R9700
- [ ] **B34-10** Execute on RX 7800 XT
- [ ] **B34-11** Verify dual-GPU expert placement
- [ ] **B34-12** Test device-loss handling
- [ ] **B34-13** Verify MXFP4 expert execution
- [ ] **B34-14** Certify sustained MoE generation
- [ ] **B34-15** Remove unsafe-default Vulkan disablement on certified hardware

## Batch 35 — Residency zero-copy

- [ ] **B35-01** Verify entropy decode lease
- [ ] **B35-02** Verify device-resident lease
- [ ] **B35-03** Verify tensor name binding
- [ ] **B35-04** Verify lifetime token
- [ ] **B35-05** Verify kernel consumer
- [ ] **B35-06** Verify GEMV adapter
- [ ] **B35-07** Verify attention consumer
- [ ] **B35-08** Verify FFN consumer
- [ ] **B35-09** Verify MoE consumer
- [ ] **B35-10** Verify recurrent consumer
- [ ] **B35-11** Prove no host bounce
- [ ] **B35-12** Prove no duplicate upload
- [ ] **B35-13** Verify cancellation-safe lease
- [ ] **B35-14** Verify retirement-safe lease
- [ ] **B35-15** Record zero-copy profiler proof

## Batch 36 — IDE debugger

- [ ] **B36-01** Verify debugger thread ownership
- [ ] **B36-02** Verify attach ownership
- [ ] **B36-03** Verify event loop
- [ ] **B36-04** Verify breakpoint
- [ ] **B36-05** Verify pause
- [ ] **B36-06** Verify resume
- [ ] **B36-07** Verify step-in
- [ ] **B36-08** Verify step-over
- [ ] **B36-09** Verify step-out
- [ ] **B36-10** Verify stack
- [ ] **B36-11** Verify variables
- [ ] **B36-12** Verify evaluate
- [ ] **B36-13** Verify failed-launch recovery
- [ ] **B36-14** Verify detach
- [ ] **B36-15** Complete 100-session debugger regression

## Batch 37 — Agent/backend

- [ ] **B37-01** Verify provider registry
- [ ] **B37-02** Verify local model
- [ ] **B37-03** Verify remote provider
- [ ] **B37-04** Verify authentication
- [ ] **B37-05** Verify SSE
- [ ] **B37-06** Verify cancellation
- [ ] **B37-07** Verify context management
- [ ] **B37-08** Verify tool schema
- [ ] **B37-09** Verify terminal tool
- [ ] **B37-10** Verify filesystem tool
- [ ] **B37-11** Verify build tool
- [ ] **B37-12** Verify debugger tool
- [ ] **B37-13** Verify browser tool
- [ ] **B37-14** Verify autonomous loop
- [ ] **B37-15** Complete 100-task reliability regression

## Batch 38 — IDE production shell

- [ ] **B38-01** Verify workspace lifecycle
- [ ] **B38-02** Verify settings
- [ ] **B38-03** Verify theme
- [ ] **B38-04** Verify DPI
- [ ] **B38-05** Verify multi-monitor
- [ ] **B38-06** Verify dock persistence
- [ ] **B38-07** Verify crash restore
- [ ] **B38-08** Verify unsaved-file recovery
- [ ] **B38-09** Verify large-file handling
- [ ] **B38-10** Verify UTF-8
- [ ] **B38-11** Verify invalid-encoding handling
- [ ] **B38-12** Verify drag and drop
- [ ] **B38-13** Verify command palette
- [ ] **B38-14** Verify keyboard routing
- [ ] **B38-15** Test clean user profile

## Batch 39 — Performance and soak

- [ ] **B39-01** Measure cold model load
- [ ] **B39-02** Measure warm model load
- [ ] **B39-03** Measure prefill TPS
- [ ] **B39-04** Measure decode TPS
- [ ] **B39-05** Measure first-token latency
- [ ] **B39-06** Run 128-token acceptance
- [ ] **B39-07** Run 512-token acceptance
- [ ] **B39-08** Run 1K-token acceptance
- [ ] **B39-09** Run long-context acceptance
- [ ] **B39-10** Run six concurrent agents
- [ ] **B39-11** Run repeated cancellation
- [ ] **B39-12** Run repeated model swap
- [ ] **B39-13** Measure RAM high-water
- [ ] **B39-14** Measure VRAM high-water
- [ ] **B39-15** Complete overnight soak

## Batch 40 — Production RC

- [ ] **B40-01** Freeze integration commit
- [ ] **B40-02** Verify clean clone
- [ ] **B40-03** Initialize submodules
- [ ] **B40-04** Configure from scratch
- [ ] **B40-05** Run Release build
- [ ] **B40-06** Run full CTest
- [ ] **B40-07** Issue REAPSELF certificate
- [ ] **B40-08** Issue Deep2 certificate
- [ ] **B40-09** Issue Beaconism certificate
- [ ] **B40-10** Issue AMD certificate
- [ ] **B40-11** Issue original architecture certificate
- [ ] **B40-12** Issue expanded IDE certificate
- [ ] **B40-13** Issue agent/backend certificate
- [ ] **B40-14** Issue installer/distribution certificate
- [ ] **B40-15** Obtain production release authority
