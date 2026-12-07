# RawrXD Wave 15 — batches 81–100, 300 acceptance actions

Pinned production checkpoint: `d1b493f3416bd932a1ff86b34d308efc262d0e45`. This is an execution continuation of the [465-target master](./31_batch_465_target_ledger_20261207.md), not 300 new requirements. All 165 IDs absent from Wave 14's 300-target overlay plus 135 explicitly marked rechecks; combined coverage is 465 distinct master IDs. None is certified by scheduling. Preserve all 36 subsystem obligations and 48 Beaconism obligations in the existing definition and backend exit matrix. No promotion from static or fixture-only evidence.

**Integration note (December 7, 2026):** Adopted as a 300-action review plan from the separate PR's source document. The pinned SHA above is a historical source checkpoint, not the current release authority. Every checked acceptance item still requires raw test evidence for the actual integrated SHA. A PR being draft/diverged does not validate its underlying feature.

## Immediate concrete implementation and integration handoff

- PR #190: reconcile its three unique launcher files with the 31-commit newer production checkpoint, then correct doubled regex escapes in the static acceptance regression. Commit `a2ccc4aee3fcc26f8db1442e3cfdfd904458dc37`. Run the actual PowerShell test and interactive Windows launcher smoke. No real GUI execution claimed.
- PR #188: retain out-of-core rollback changes, verify current base and execute the existing native regression; no implied PASS.
- Review #179/#181 tokenizer overlap, #186 multi-GPU, #191 routing, #193 architecture isolation, and #169 evidence validator. Consolidate unique changes rather than overwrite parallel edits. Before every integration inspect actual merge base, blob differences and CI.
- For every target: locate active implementation, fix missing code if any, run positive and negative tests on the integrated source SHA, attach exact executable/model/device evidence when required. Mark blocked when an applicable runtime or hardware is unavailable. Do not mark rechecks as new completion.

## Allocation

- REAP / REAPSELF: 48 (12 carry-in, 36 rechecks)
- Deep2 / native compute: 48 (42 carry-in, 6 rechecks)
- Beaconism / residency: 45 (9 carry-in, 36 rechecks)
- Original architecture / runtime: 42 (9 carry-in, 33 rechecks)
- Expanded IDE / tools: 69 (69 carry-in, 0 rechecks)
- Production release / services: 48 (24 carry-in, 24 rechecks)

Three tasks per selected ledger; three batches give six slots to Expanded IDE to cover all its carry-in IDs. Primary 81–90; kicker 91–100.

## Batch 81 — Primary (15 actions)

### Expanded IDE / tools

- [ ] **05.10** Verify model selector and backend discovery — CARRY-IN
- [ ] **05.11** Verify agent tool permissions and cancellation — CARRY-IN
- [ ] **05.12** Connect Sunshine lifecycle to IDE — CARRY-IN

### REAP / REAPSELF

- [ ] **01.13** Verify package identity and L2 checksums — CARRY-IN
- [ ] **01.14** Connect device-resident reconstruction to consumers — CARRY-IN
- [ ] **01.15** Produce reproducible standalone REAPSELF certificate — CARRY-IN

### Deep2 / native compute

- [ ] **02.10** Enable safe native Vulkan MoE routing — CARRY-IN
- [ ] **02.11** Prove persistent KV read/write ownership — CARRY-IN
- [ ] **02.12** Verify multistep prefill-to-decode parity — CARRY-IN

### Production release / services

- [ ] **06.13** Perform clean-machine installer smoke — CARRY-IN
- [ ] **06.14** Freeze signed release manifest and hashes — CARRY-IN
- [ ] **06.15** Publish only after all mandatory gates PASS — CARRY-IN

### Beaconism / residency

- [ ] **11.13** Measure dual-GPU throughput — CARRY-IN
- [ ] **11.14** Measure transfer overhead — CARRY-IN
- [ ] **11.15** Issue dual-GPU acceptance receipt — CARRY-IN

## Batch 82 — Primary (15 actions)

### Expanded IDE / tools

- [ ] **05.13** Connect ScreenPilot vision inference — CARRY-IN
- [ ] **05.14** Run repeated IDE cold-start and shutdown — CARRY-IN
- [ ] **05.15** Certify editor+AI+agent E2E workflow — CARRY-IN

### Production release / services

- [ ] **16.10** Provide model load/unload feedback — CARRY-IN
- [ ] **16.11** Enforce authentication on exposed ports — CARRY-IN
- [ ] **16.12** Validate tool-call responses — CARRY-IN

### REAP / REAPSELF

- [ ] **10.13** Reduce decoded host staging — CARRY-IN
- [ ] **10.14** Verify GPU lease handoff — CARRY-IN
- [ ] **10.15** Publish full-parity entropy receipt — CARRY-IN

### Deep2 / native compute

- [ ] **02.13** Sustain dual-GPU decoding without fallback — CARRY-IN
- [ ] **02.14** Measure decode TPS and memory at fixed SHA — CARRY-IN
- [ ] **02.15** Issue R19/R20 native runtime acceptance receipts — CARRY-IN

### Beaconism / residency

- [ ] **13.13** Compare GPU/CPU cache parity — CARRY-IN
- [ ] **13.14** Stress 1000 session reuses — CARRY-IN
- [ ] **13.15** Publish KV lifecycle receipt — CARRY-IN

## Batch 83 — Primary (15 actions)

### Expanded IDE / tools

- [ ] **18.07** Return exact process exit code — CARRY-IN
- [ ] **18.08** Apply tool-call timeout — CARRY-IN
- [ ] **18.09** Cancel spawned commands — CARRY-IN

### Production release / services

- [ ] **16.13** Handle request timeouts — CARRY-IN
- [ ] **16.14** Run sustained 100-client test — CARRY-IN
- [ ] **16.15** Publish server compatibility receipt — CARRY-IN

### REAP / REAPSELF

- [ ] **24.13** Prove exact reconstruction where promised — CARRY-IN
- [ ] **24.14** Test memory-bounded ROM decode — CARRY-IN
- [ ] **24.15** Publish ROM certification — CARRY-IN

### Deep2 / native compute

- [ ] **07.10** Isolate first divergent reduction op — CARRY-IN
- [ ] **07.11** Validate accumulator precision — CARRY-IN
- [ ] **07.12** Test descriptor lifetime across dispatch — CARRY-IN

### Original architecture / runtime

- [ ] **14.13** Test troublesome model templates — CARRY-IN
- [ ] **14.14** Run long Unicode generation — CARRY-IN
- [ ] **14.15** Publish tokenizer acceptance — CARRY-IN

## Batch 84 — Primary (15 actions)

### Expanded IDE / tools

- [ ] **18.10** Prevent stale result reuse — CARRY-IN
- [ ] **18.11** Support workspace file operations — CARRY-IN
- [ ] **18.12** Support browser and debugger tools — CARRY-IN

### Original architecture / runtime

- [ ] **25.13** Handle unsupported target explicitly — CARRY-IN
- [ ] **25.14** Test real representative workload — CARRY-IN
- [ ] **25.15** Publish emulator certificate — CARRY-IN

### Production release / services

- [ ] **17.10** Enforce timeout — CARRY-IN
- [ ] **17.11** Prevent duplicate emitted tokens — CARRY-IN
- [ ] **17.12** Expose provider health to UI — CARRY-IN

### REAP / REAPSELF

- [ ] **26.13** Handle clean unload — CARRY-IN
- [ ] **26.14** Recover from bad package — CARRY-IN
- [ ] **26.15** Publish loader support matrix — CARRY-IN

### Deep2 / native compute

- [ ] **07.13** Test async fence completion — CARRY-IN
- [ ] **07.14** Benchmark warm/cold GPU decode — CARRY-IN
- [ ] **07.15** Publish Q4/Q6 GPU parity receipt — CARRY-IN

## Batch 85 — Primary (15 actions)

### Expanded IDE / tools

- [ ] **18.13** Test repeated tool-failure recovery — CARRY-IN
- [ ] **18.14** Benchmark cold and warm runs — CARRY-IN
- [ ] **18.15** Publish agent reliability receipt — CARRY-IN

### Beaconism / residency

- [ ] **27.13** Exercise concurrent patch attempts — CARRY-IN
- [ ] **27.14** Remove archived no-op patch symbols — CARRY-IN
- [ ] **27.15** Publish patch correctness receipt — CARRY-IN

### Original architecture / runtime

- [ ] **29.13** Detect embedded secrets — CARRY-IN
- [ ] **29.14** Validate dependency provenance — CARRY-IN
- [ ] **29.15** Publish config and security receipts — CARRY-IN

### Production release / services

- [ ] **17.13** Integrate agent execution — CARRY-IN
- [ ] **17.14** Record provider fallback reason — CARRY-IN
- [ ] **17.15** Publish Colibri E2E receipt — CARRY-IN

### REAP / REAPSELF

- [ ] **01.01** Prove package-only reconstruction with original GGUF absent — RECHECK
- [ ] **01.02** Confirm RAW and ZERO codec byte parity — RECHECK
- [ ] **01.03** Confirm CONSTANT and REPEAT codec byte parity — RECHECK

## Batch 86 — Primary (15 actions)

### Expanded IDE / tools

- [ ] **19.07** Step out — CARRY-IN
- [ ] **19.08** Pause and continue — CARRY-IN
- [ ] **19.09** Inspect stack frames — CARRY-IN

### Expanded IDE / tools

- [ ] **19.10** Inspect variables and threads — CARRY-IN
- [ ] **19.11** Capture debugger stdout/stderr — CARRY-IN
- [ ] **19.12** Propagate target exit status — CARRY-IN

### Deep2 / native compute

- [ ] **08.10** Synchronize SSM buffers with KV path — CARRY-IN
- [ ] **08.11** Compare CPU and GPU SSM outputs — CARRY-IN
- [ ] **08.12** Test two concurrent SSM sessions — CARRY-IN

### Beaconism / residency

- [ ] **03.01** Enforce generation-qualified admission/release — RECHECK
- [ ] **03.02** Reject stale/double lease release — RECHECK
- [ ] **03.03** Coalesce same-tensor concurrent acquisitions — RECHECK

### Original architecture / runtime

- [ ] **04.01** Use actual immutable file-backed tensor bytes — RECHECK
- [ ] **04.02** Enforce transactional patch publication — RECHECK
- [ ] **04.03** Reconstruct base before patch reapply — RECHECK

## Batch 87 — Primary (15 actions)

### Expanded IDE / tools

- [ ] **19.13** Restart debug session — CARRY-IN
- [ ] **19.14** Clean stale debug resources — CARRY-IN
- [ ] **19.15** Publish DAP integration receipt — CARRY-IN

### REAP / REAPSELF

- [ ] **01.04** Confirm DICTIONARY reference bounds — RECHECK
- [ ] **01.05** Confirm BITPACK and DELTA parity — RECHECK
- [ ] **01.06** Confirm RLE and LZ parity — RECHECK

### Deep2 / native compute

- [ ] **08.13** Test cancellation mid-scan — CARRY-IN
- [ ] **08.14** Measure SSM throughput — CARRY-IN
- [ ] **08.15** Publish SSM GPU certificate — CARRY-IN

### Beaconism / residency

- [ ] **03.04** Preserve pinned residency through eviction — RECHECK
- [ ] **03.05** Bound prefetch queue and cancellation — RECHECK
- [ ] **03.06** Drain shutdown futures before destruction — RECHECK

### Production release / services

- [ ] **30.13** Generate artifact SHA-256 manifest — CARRY-IN
- [ ] **30.14** Perform clean checkout smoke — CARRY-IN
- [ ] **30.15** Block promotion on missing evidence — CARRY-IN

## Batch 88 — Primary (15 actions)

### Expanded IDE / tools

- [ ] **20.07** Report exact exit code — CARRY-IN
- [ ] **20.08** Support Unicode output — CARRY-IN
- [ ] **20.09** Cancel active command — CARRY-IN

### Production release / services

- [ ] **31.10** Run R9700-only endurance — CARRY-IN
- [ ] **31.11** Run RX7800XT-only endurance — CARRY-IN
- [ ] **31.12** Run dual-GPU endurance — CARRY-IN

### REAP / REAPSELF

- [ ] **01.07** Prove range-entropy decoder exactness — RECHECK
- [ ] **01.08** Verify GPU Fenwick decoder against CPU on every record — RECHECK
- [ ] **01.09** Reject corrupt record before output publication — RECHECK

### Deep2 / native compute

- [ ] **09.10** Free stale command buffers — CARRY-IN
- [ ] **09.11** Recompute state after fallback — CARRY-IN
- [ ] **09.12** Test 24/128 expert reduction semantics — CARRY-IN

### Beaconism / residency

- [ ] **03.07** Verify reentrant observer callbacks — RECHECK
- [ ] **03.08** Account RAM alignment and mapped bytes — RECHECK
- [ ] **03.09** Account external GPU reservations — RECHECK

## Batch 89 — Primary (15 actions)

### Expanded IDE / tools

- [ ] **20.10** Terminate orphan child — CARRY-IN
- [ ] **20.11** Resize terminal viewport — CARRY-IN
- [ ] **20.12** Select shell profile — CARRY-IN

### Original architecture / runtime

- [ ] **04.04** Check patch toggle and removal rollback — RECHECK
- [ ] **04.05** Bound base-plus-patch-plus-staging memory — RECHECK
- [ ] **04.06** Resolve real native backend entrypoints — RECHECK

### Production release / services

- [ ] **31.13** Run cancellation/device-loss storm — CARRY-IN
- [ ] **31.14** Verify source-bound all-green receipts — CARRY-IN
- [ ] **31.15** Freeze signed production certificate — CARRY-IN

### REAP / REAPSELF

- [ ] **01.10** Bound transient scratch workspace — RECHECK
- [ ] **01.11** Enforce host-only Beaconism admission in memoryless mode — RECHECK
- [ ] **01.12** Release generation-qualified reservations on every exit — RECHECK

### Deep2 / native compute

- [ ] **09.13** Compare original/reduced coherent generation — CARRY-IN
- [ ] **09.14** Run 1K-token MoE endurance — CARRY-IN
- [ ] **09.15** Publish device-loss-free MoE receipt — CARRY-IN

## Batch 90 — Primary (15 actions)

### Expanded IDE / tools

- [ ] **20.13** Reopen terminal session — CARRY-IN
- [ ] **20.14** Stress repeated command execution — CARRY-IN
- [ ] **20.15** Publish terminal acceptance — CARRY-IN

### Original architecture / runtime

- [ ] **04.07** Exclude archived linker stubs — RECHECK
- [ ] **04.08** Validate model architecture metadata — RECHECK
- [ ] **04.09** Connect canonical REAP ROM loader — RECHECK

### Beaconism / residency

- [ ] **03.10** Reject device-unsafe placement after quarantine — RECHECK
- [ ] **03.11** Recover only drained device generations — RECHECK
- [ ] **03.12** Track cross-GPU ownership and transfers — RECHECK

### Production release / services

- [ ] **06.01** Parse-check release verification scripts — RECHECK
- [ ] **06.02** Reject certification without source SHA — RECHECK
- [ ] **06.03** Verify receipt-to-source identity — RECHECK

### REAP / REAPSELF

- [ ] **10.01** Freeze CPU range-coder golden vectors — RECHECK
- [ ] **10.02** Validate Fenwick update arithmetic — RECHECK
- [ ] **10.03** Match Fenwick rescale threshold — RECHECK

## Batch 91 — Kicker (15 actions)

### Expanded IDE / tools

- [ ] **21.07** Prevent cross-origin leakage — CARRY-IN
- [ ] **21.08** Cancel navigation — CARRY-IN
- [ ] **21.09** Handle offline mode — CARRY-IN

### Beaconism / residency

- [ ] **03.13** Prove no memoryless host-to-GPU spill — RECHECK
- [ ] **03.14** Stress concurrent session acquire/release — RECHECK
- [ ] **03.15** Certify live R9700/RX7800XT memory bounds — RECHECK

### Original architecture / runtime

- [ ] **04.10** Connect native emulator execution — RECHECK
- [ ] **04.11** Verify MASM symbol ownership — RECHECK
- [ ] **04.12** Connect GPU tensor consumption — RECHECK

### Deep2 / native compute

- [ ] **12.07** Verify RoPE positions — CARRY-IN
- [ ] **12.08** Verify MoE router and expert GEMV — CARRY-IN
- [ ] **12.09** Verify SSM state updates — CARRY-IN

### Production release / services

- [ ] **06.04** Check artifact length, checksum and mutation — RECHECK
- [ ] **06.05** Preserve failed-job logs — RECHECK
- [ ] **06.06** Generate CTest JUnit artifacts — RECHECK

## Batch 92 — Kicker (15 actions)

### Expanded IDE / tools

- [ ] **21.10** Dispose navigation callbacks — CARRY-IN
- [ ] **21.11** Isolate browser sessions — CARRY-IN
- [ ] **21.12** Invoke browser agent tool — CARRY-IN

### Expanded IDE / tools

- [ ] **21.13** Observe WebView dependency packaging — CARRY-IN
- [ ] **21.14** Test repeated open/close — CARRY-IN
- [ ] **21.15** Publish browser acceptance — CARRY-IN

### Deep2 / native compute

- [ ] **12.10** Verify entropy decode reference — CARRY-IN
- [ ] **12.11** Verify tokenizer encode/decode — CARRY-IN
- [ ] **12.12** Measure thread scaling — CARRY-IN

### Beaconism / residency

- [ ] **11.01** Record exact physical GPU identities — RECHECK
- [ ] **11.02** Assign layers by available VRAM — RECHECK
- [ ] **11.03** Enforce per-device residency limits — RECHECK

### Original architecture / runtime

- [ ] **04.13** Verify CPU/GPU architecture parity — RECHECK
- [ ] **04.14** Test source-independent runtime reload — RECHECK
- [ ] **04.15** Produce original architecture runtime certificate — RECHECK

## Batch 93 — Kicker (15 actions)

### Expanded IDE / tools

- [ ] **22.07** Support multi-monitor coordinates — CARRY-IN
- [ ] **22.08** Connect actual vision model — CARRY-IN
- [ ] **22.09** Generate structured observation — CARRY-IN

### REAP / REAPSELF

- [ ] **10.04** Verify initial range-code bytes — RECHECK
- [ ] **10.05** Verify cumulative model lookup — RECHECK
- [ ] **10.06** Verify bitstream termination — RECHECK

### Deep2 / native compute

- [ ] **12.13** Detect nonfinite logits — CARRY-IN
- [ ] **12.14** Check CPU fallback ownership — CARRY-IN
- [ ] **12.15** Publish scalar reference hash — CARRY-IN

### Beaconism / residency

- [ ] **11.04** Avoid duplicate tensor uploads — RECHECK
- [ ] **11.05** Bind KV buffers to owning device — RECHECK
- [ ] **11.06** Synchronize cross-device transfers — RECHECK

### Original architecture / runtime

- [ ] **14.01** Parse tokenizer metadata safely — RECHECK
- [ ] **14.02** Validate vocabulary size — RECHECK
- [ ] **14.03** Preserve architecture special tokens — RECHECK

## Batch 94 — Kicker (15 actions)

### Expanded IDE / tools

- [ ] **22.10** Plan bounded actions — CARRY-IN
- [ ] **22.11** Validate mouse coordinates — CARRY-IN
- [ ] **22.12** Validate keyboard action policy — CARRY-IN

### Production release / services

- [ ] **06.07** Build Win32 native Release cleanly — RECHECK
- [ ] **06.08** Build Linux reference closure targets — RECHECK
- [ ] **06.09** Detect unresolved symbols and no-op stubs — RECHECK

### REAP / REAPSELF

- [ ] **10.07** Validate GPU block offsets — RECHECK
- [ ] **10.08** Reject truncated block transfer — RECHECK
- [ ] **10.09** Handle GPU decoder cancellation — RECHECK

### Deep2 / native compute

- [ ] **15.07** Validate head count and GQA factors — CARRY-IN
- [ ] **15.08** Validate layer index bounds — CARRY-IN
- [ ] **15.09** Validate FFN dimensions — CARRY-IN

### Beaconism / residency

- [ ] **11.07** Track command-buffer ownership — RECHECK
- [ ] **11.08** Test draft/target split — RECHECK
- [ ] **11.09** Test device-specific quarantine — RECHECK

## Batch 95 — Kicker (15 actions)

### Expanded IDE / tools

- [ ] **22.13** Cancel in-progress action — CARRY-IN
- [ ] **22.14** Stress see-reason-act loop — CARRY-IN
- [ ] **22.15** Publish visual inference E2E receipt — CARRY-IN

### Production release / services

- [ ] **06.10** Build independently reproducible package — RECHECK
- [ ] **06.11** Inventory shipping binary dependencies — RECHECK
- [ ] **06.12** Capture dual-GPU hardware receipts — RECHECK

### REAP / REAPSELF

- [ ] **10.10** Compare all entropy blocks to CPU — RECHECK
- [ ] **10.11** Investigate historical 563/566 failures — RECHECK
- [ ] **10.12** Prohibit silent CPU fallback in certified path — RECHECK

### Original architecture / runtime

- [ ] **14.04** Handle Harmony and plain templates — RECHECK
- [ ] **14.05** Verify token-to-byte decode — RECHECK
- [ ] **14.06** Handle split UTF-8 sequences — RECHECK

### Deep2 / native compute

- [ ] **15.10** Reject unsupported metadata explicitly — CARRY-IN
- [ ] **15.11** Load known reference prompts — CARRY-IN
- [ ] **15.12** Compare CPU logits — CARRY-IN

## Batch 96 — Kicker (15 actions)

### Expanded IDE / tools

- [ ] **23.07** Validate input routing — CARRY-IN
- [ ] **23.08** Constrain network exposure — CARRY-IN
- [ ] **23.09** Authenticate sessions — CARRY-IN

### Original architecture / runtime

- [ ] **14.07** Reject invalid continuation bytes — RECHECK
- [ ] **14.08** Handle cancellation mid-codepoint — RECHECK
- [ ] **14.09** Apply EOS and stop sequences — RECHECK

### Production release / services

- [ ] **16.01** Bind loopback server lifecycle — RECHECK
- [ ] **16.02** Implement model listing — RECHECK
- [ ] **16.03** Validate completion request JSON — RECHECK

### REAP / REAPSELF

- [ ] **24.01** Version ROM format — RECHECK
- [ ] **24.02** Bind source model SHA — RECHECK
- [ ] **24.03** Enumerate stored tensors — RECHECK

### Beaconism / residency

- [ ] **11.10** Rebalance after device loss — RECHECK
- [ ] **11.11** Verify single-GPU fallback quality — RECHECK
- [ ] **11.12** Run concurrent agent decode — RECHECK

## Batch 97 — Kicker (15 actions)

### Expanded IDE / tools

- [ ] **23.10** Handle reconnect — CARRY-IN
- [ ] **23.11** Handle display resolution change — CARRY-IN
- [ ] **23.12** Handle encoder failure — CARRY-IN

### Beaconism / residency

- [ ] **13.01** Reset KV metadata on new request — RECHECK
- [ ] **13.02** Reject overflow at max position — RECHECK
- [ ] **13.03** Isolate concurrent session KV — RECHECK

### Original architecture / runtime

- [ ] **14.10** Prevent duplicate streamed bytes — RECHECK
- [ ] **14.11** Verify server/client stream agreement — RECHECK
- [ ] **14.12** Compare reference token IDs — RECHECK

### Production release / services

- [ ] **16.04** Validate chat template selection — RECHECK
- [ ] **16.05** Stream valid SSE events — RECHECK
- [ ] **16.06** Handle cancellation/disconnect — RECHECK

### REAP / REAPSELF

- [ ] **24.04** Preserve reconstruction metadata — RECHECK
- [ ] **24.05** Validate physical offsets — RECHECK
- [ ] **24.06** Verify ROM manifest checksum — RECHECK

## Batch 98 — Kicker (15 actions)

### Expanded IDE / tools

- [ ] **23.13** Test Windows runtime lifecycle — CARRY-IN
- [ ] **23.14** Package required components — CARRY-IN
- [ ] **23.15** Publish Sunshine acceptance — CARRY-IN

### Expanded IDE / tools

- [ ] **28.07** Cancel synthesis — CARRY-IN
- [ ] **28.08** Reject empty text — CARRY-IN
- [ ] **28.09** Handle lost output device — CARRY-IN

### Deep2 / native compute

- [ ] **15.13** Compare Vulkan logits — CARRY-IN
- [ ] **15.14** Record per-family limitations — CARRY-IN
- [ ] **15.15** Publish architecture support matrix — CARRY-IN

### Beaconism / residency

- [ ] **13.04** Validate prefill-to-decode handoff — RECHECK
- [ ] **13.05** Test per-token KV append — RECHECK
- [ ] **13.06** Test attention over cached keys — RECHECK

### Original architecture / runtime

- [ ] **25.01** Define supported emulated targets — RECHECK
- [ ] **25.02** Load canonical emulator implementation — RECHECK
- [ ] **25.03** Implement memory address model — RECHECK

## Batch 99 — Kicker (15 actions)

### Expanded IDE / tools

- [ ] **28.10** Recover after TTS failure — CARRY-IN
- [ ] **28.11** Release audio buffers — CARRY-IN
- [ ] **28.12** Expose IDE UI control — CARRY-IN

### REAP / REAPSELF

- [ ] **24.07** Reject corrupt ROM input — RECHECK
- [ ] **24.08** Support stream-only ROM loader — RECHECK
- [ ] **24.09** Map ROM architecture — RECHECK

### Deep2 / native compute

- [ ] **02.01** Capture CPU reference prefill logits — RECHECK
- [ ] **02.02** Capture native prefill logits — RECHECK
- [ ] **02.03** Report first-divergent token/op — RECHECK

### Production release / services

- [ ] **16.07** Enforce concurrent request admission — RECHECK
- [ ] **16.08** Reject oversized payloads — RECHECK
- [ ] **16.09** Bound worker threads — RECHECK

### Beaconism / residency

- [ ] **13.07** Test cache layout across GQA heads — RECHECK
- [ ] **13.08** Handle cancellation cleanup — RECHECK
- [ ] **13.09** Handle unload/reload cleanup — RECHECK

## Batch 100 — Kicker (15 actions)

### Expanded IDE / tools

- [ ] **28.13** Expose agent tool safely — CARRY-IN
- [ ] **28.14** Test 100 repeated syntheses — CARRY-IN
- [ ] **28.15** Publish TTS acceptance — CARRY-IN

### Production release / services

- [ ] **17.01** Discover local provider endpoint — RECHECK
- [ ] **17.02** Validate model listing schema — RECHECK
- [ ] **17.03** Select provider model — RECHECK

### REAP / REAPSELF

- [ ] **24.10** Connect REAPSELF records — RECHECK
- [ ] **24.11** Connect Deep2 runtime — RECHECK
- [ ] **24.12** Support format migration — RECHECK

### Deep2 / native compute

- [ ] **02.04** Verify Q4_K lm_head GEMV parity — RECHECK
- [ ] **02.05** Verify Q6_K dequant/GEMV parity — RECHECK
- [ ] **02.06** Verify MXFP4 router/expert parity — RECHECK

### Original architecture / runtime

- [ ] **25.04** Implement CPU/device register abstraction — RECHECK
- [ ] **25.05** Decode valid instructions — RECHECK
- [ ] **25.06** Trap invalid instructions — RECHECK
