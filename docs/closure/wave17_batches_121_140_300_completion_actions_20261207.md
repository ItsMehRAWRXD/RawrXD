# RawrXD Wave 17 — batches 121–140, 300 integration and completion actions

Pinned production checkpoint: `4e1c9dfea9dad3c94974239fec4f1963174b1422`. The 465-target master remains authoritative; this wave covers the 165 IDs omitted by Wave 16 and 135 deliberate rechecks. These are 300 distinct IDs within this rotation, not 300 additional requirements or 300 completed implementations. Across Waves 16 and 17 all 465 master IDs are scheduled. No requirement outside the slice is waived.

## Verified integration work

- PR #188: `9a0fd54a8d45752fdc76444f5373fb64a1bad267` reconciles against production `151aa027f2d51abd5ad44dfcf26ae248e700e902`. Out-of-core runtime source is equivalent after ignoring comments/whitespace; regression blob is identical. Preserve newer production source, retain only two unique closure documents. No runtime pass asserted.
- PR #200: `cfd795d164a30897bd22330a8ea9b9686899ac84` reconciles three non-overlapping files (elastic residency, placement test, CMake) with 25 newer upstream commits. Run the named placement test; do not infer physical device residency from a fixture.
- Original launcher: production contains launcher acceptance source; reconcile unique #190 and #203 changes, run interactive Windows acceptance against a clean Release build. Do not accept static fixture tests as actual GUI execution.
- Deep2: verify multi-GPU registration and evidence at integrated SHA; reconcile unique #197 provenance, #198 completion generations, #191 routing and remaining overlaps before certification. No force pushes, no stale source replacement.

## Execution requirements

For each item locate the active production call site, implement missing behavior, compile and run positive/negative tests, retain exact-SHA artifacts, and execute real model/GUI/GPU acceptance where applicable. Mark FAIL or BLOCKED explicitly. No checkbox is checked merely by adding this file. The [465 master](./31_batch_465_target_ledger_20261207.md), [36-subsystem definition](./36_subsystem_backend_definition_of_done_20261207.md) and [48-obligation Beaconism/backend matrix](./complete_ide_subsystem_and_backend_exit_matrix_20261207.md) remain in force.

## Allocation

- REAP / REAPSELF: 48 (9 carry-in, 39 rechecks)
- Deep2 / native compute: 48 (39 carry-in, 9 rechecks)
- Beaconism / residency: 45 (9 carry-in, 36 rechecks)
- Original architecture / runtime: 42 (9 carry-in, 33 rechecks)
- Expanded IDE / tools: 72 (72 carry-in, 0 rechecks)
- Production release / services: 45 (27 carry-in, 18 rechecks)

Five groups of three tasks per batch; four batches allocate two groups to Expanded IDE to cover all carry-in obligations. Primary 121–130, kicker 131–140.

## Batch 121 — Primary (15 actions)

### Expanded IDE / tools

- [ ] **05.01** Preserve dirty-state across failed save — CARRY-IN
- [ ] **05.02** Restore active tab selection on load failure — CARRY-IN
- [ ] **05.03** Validate all tab identity boundaries — CARRY-IN

### REAP / REAPSELF

- [ ] **01.01** Prove package-only reconstruction with original GGUF absent — CARRY-IN
- [ ] **01.02** Confirm RAW and ZERO codec byte parity — CARRY-IN
- [ ] **01.03** Confirm CONSTANT and REPEAT codec byte parity — CARRY-IN

### Deep2 / native compute

- [ ] **02.01** Capture CPU reference prefill logits — CARRY-IN
- [ ] **02.02** Capture native prefill logits — CARRY-IN
- [ ] **02.03** Report first-divergent token/op — CARRY-IN

### Beaconism / residency

- [ ] **11.01** Record exact physical GPU identities — CARRY-IN
- [ ] **11.02** Assign layers by available VRAM — CARRY-IN
- [ ] **11.03** Enforce per-device residency limits — CARRY-IN

### Production release / services

- [ ] **06.01** Parse-check release verification scripts — CARRY-IN
- [ ] **06.02** Reject certification without source SHA — CARRY-IN
- [ ] **06.03** Verify receipt-to-source identity — CARRY-IN

## Batch 122 — Primary (15 actions)

### Expanded IDE / tools

- [ ] **05.04** Recover UTF-8 and unsaved document sessions — CARRY-IN
- [ ] **05.05** Test canonical GUI launcher from clean checkout — CARRY-IN
- [ ] **05.06** Run Win32 terminal lifecycle smoke — CARRY-IN

### REAP / REAPSELF

- [ ] **24.01** Version ROM format — CARRY-IN
- [ ] **24.02** Bind source model SHA — CARRY-IN
- [ ] **24.03** Enumerate stored tensors — CARRY-IN

### Deep2 / native compute

- [ ] **02.04** Verify Q4_K lm_head GEMV parity — CARRY-IN
- [ ] **02.05** Verify Q6_K dequant/GEMV parity — CARRY-IN
- [ ] **02.06** Verify MXFP4 router/expert parity — CARRY-IN

### Production release / services

- [ ] **16.01** Bind loopback server lifecycle — CARRY-IN
- [ ] **16.02** Implement model listing — CARRY-IN
- [ ] **16.03** Validate completion request JSON — CARRY-IN

### Beaconism / residency

- [ ] **13.01** Reset KV metadata on new request — CARRY-IN
- [ ] **13.02** Reject overflow at max position — CARRY-IN
- [ ] **13.03** Isolate concurrent session KV — CARRY-IN

## Batch 123 — Primary (15 actions)

### Expanded IDE / tools

- [ ] **05.07** Run DAP launch/step/stop smoke — CARRY-IN
- [ ] **05.08** Verify browser HTTPS and DOM — CARRY-IN
- [ ] **05.09** Verify workspace indexing and file search — CARRY-IN

### REAP / REAPSELF

- [ ] **26.01** Select GGUF path — CARRY-IN
- [ ] **26.02** Enumerate GGUF shards — CARRY-IN
- [ ] **26.03** Select REAP package — CARRY-IN

### Deep2 / native compute

- [ ] **07.01** Enumerate R9700 and RX7800XT physical adapters — CARRY-IN
- [ ] **07.02** Verify PCI and vendor identity — CARRY-IN
- [ ] **07.03** Validate Q4_K packed block geometry — CARRY-IN

### Original architecture / runtime

- [ ] **14.01** Parse tokenizer metadata safely — CARRY-IN
- [ ] **14.02** Validate vocabulary size — CARRY-IN
- [ ] **14.03** Preserve architecture special tokens — CARRY-IN

### Production release / services

- [ ] **16.04** Validate chat template selection — CARRY-IN
- [ ] **16.05** Stream valid SSE events — CARRY-IN
- [ ] **16.06** Handle cancellation/disconnect — CARRY-IN

## Batch 124 — Primary (15 actions)

### Expanded IDE / tools

- [ ] **18.01** Validate tool schema — CARRY-IN
- [ ] **18.02** Check tool permission policy — CARRY-IN
- [ ] **18.03** Bind authorized model endpoint — CARRY-IN

### Original architecture / runtime

- [ ] **25.01** Define supported emulated targets — CARRY-IN
- [ ] **25.02** Load canonical emulator implementation — CARRY-IN
- [ ] **25.03** Implement memory address model — CARRY-IN

### REAP / REAPSELF

- [ ] **01.04** Confirm DICTIONARY reference bounds — RECHECK
- [ ] **01.05** Confirm BITPACK and DELTA parity — RECHECK
- [ ] **01.06** Confirm RLE and LZ parity — RECHECK

### Deep2 / native compute

- [ ] **07.04** Verify Q4_K block-wise dot products — CARRY-IN
- [ ] **07.05** Validate Q6_K scales and zero points — CARRY-IN
- [ ] **07.06** Compare Vulkan GEMV output to scalar CPU — CARRY-IN

### Beaconism / residency

- [ ] **27.01** Resolve original tensor by model SHA — CARRY-IN
- [ ] **27.02** Validate patch type — CARRY-IN
- [ ] **27.03** Validate patch range — CARRY-IN

## Batch 125 — Primary (15 actions)

### Expanded IDE / tools

- [ ] **18.04** Track per-agent conversation — CARRY-IN
- [ ] **18.05** Constrain tool recursion — CARRY-IN
- [ ] **18.06** Capture stdout/stderr separately — CARRY-IN

### Expanded IDE / tools

- [ ] **18.07** Return exact process exit code — CARRY-IN
- [ ] **18.08** Apply tool-call timeout — CARRY-IN
- [ ] **18.09** Cancel spawned commands — CARRY-IN

### Beaconism / residency

- [ ] **03.01** Enforce generation-qualified admission/release — RECHECK
- [ ] **03.02** Reject stale/double lease release — RECHECK
- [ ] **03.03** Coalesce same-tensor concurrent acquisitions — RECHECK

### Original architecture / runtime

- [ ] **29.01** Define config schema/version — CARRY-IN
- [ ] **29.02** Load persisted settings — CARRY-IN
- [ ] **29.03** Apply environment overrides — CARRY-IN

### Production release / services

- [ ] **17.01** Discover local provider endpoint — CARRY-IN
- [ ] **17.02** Validate model listing schema — CARRY-IN
- [ ] **17.03** Select provider model — CARRY-IN

## Batch 126 — Primary (15 actions)

### Expanded IDE / tools

- [ ] **19.01** Launch debug adapter process — CARRY-IN
- [ ] **19.02** Attach when advertised — CARRY-IN
- [ ] **19.03** Set and clear breakpoints — CARRY-IN

### Deep2 / native compute

- [ ] **08.01** Discover SSM architecture in model metadata — CARRY-IN
- [ ] **08.02** Map input projection tensor shapes — CARRY-IN
- [ ] **08.03** Implement depthwise causal conv1d — CARRY-IN

### REAP / REAPSELF

- [ ] **01.07** Prove range-entropy decoder exactness — RECHECK
- [ ] **01.08** Verify GPU Fenwick decoder against CPU on every record — RECHECK
- [ ] **01.09** Reject corrupt record before output publication — RECHECK

### Beaconism / residency

- [ ] **03.04** Preserve pinned residency through eviction — RECHECK
- [ ] **03.05** Bound prefetch queue and cancellation — RECHECK
- [ ] **03.06** Drain shutdown futures before destruction — RECHECK

### Original architecture / runtime

- [ ] **04.01** Use actual immutable file-backed tensor bytes — RECHECK
- [ ] **04.02** Enforce transactional patch publication — RECHECK
- [ ] **04.03** Reconstruct base before patch reapply — RECHECK

## Batch 127 — Primary (15 actions)

### Expanded IDE / tools

- [ ] **19.04** Verify conditional breakpoint handling — CARRY-IN
- [ ] **19.05** Step over — CARRY-IN
- [ ] **19.06** Step into — CARRY-IN

### REAP / REAPSELF

- [ ] **01.10** Bound transient scratch workspace — RECHECK
- [ ] **01.11** Enforce host-only Beaconism admission in memoryless mode — RECHECK
- [ ] **01.12** Release generation-qualified reservations on every exit — RECHECK

### Deep2 / native compute

- [ ] **08.04** Verify convolution padding boundaries — CARRY-IN
- [ ] **08.05** Verify recurrent scan state — CARRY-IN
- [ ] **08.06** Handle state reset on new request — CARRY-IN

### Production release / services

- [ ] **17.04** Forward generation request — CARRY-IN
- [ ] **17.05** Receive streaming SSE — CARRY-IN
- [ ] **17.06** Handle empty chunks — CARRY-IN

### Beaconism / residency

- [ ] **03.07** Verify reentrant observer callbacks — RECHECK
- [ ] **03.08** Account RAM alignment and mapped bytes — RECHECK
- [ ] **03.09** Account external GPU reservations — RECHECK

## Batch 128 — Primary (15 actions)

### Expanded IDE / tools

- [ ] **19.07** Step out — CARRY-IN
- [ ] **19.08** Pause and continue — CARRY-IN
- [ ] **19.09** Inspect stack frames — CARRY-IN

### Production release / services

- [ ] **30.01** Record branch head SHA — CARRY-IN
- [ ] **30.02** Deduplicate redundant CI triggers — CARRY-IN
- [ ] **30.03** Compile clean Win32 Release — CARRY-IN

### REAP / REAPSELF

- [ ] **01.13** Verify package identity and L2 checksums — RECHECK
- [ ] **01.14** Connect device-resident reconstruction to consumers — RECHECK
- [ ] **01.15** Produce reproducible standalone REAPSELF certificate — RECHECK

### Deep2 / native compute

- [ ] **09.01** Validate expert count and active-expert metadata — CARRY-IN
- [ ] **09.02** Compare router top-k indices — CARRY-IN
- [ ] **09.03** Verify expert weight quantization — CARRY-IN

### Original architecture / runtime

- [ ] **04.04** Check patch toggle and removal rollback — RECHECK
- [ ] **04.05** Bound base-plus-patch-plus-staging memory — RECHECK
- [ ] **04.06** Resolve real native backend entrypoints — RECHECK

## Batch 129 — Primary (15 actions)

### Expanded IDE / tools

- [ ] **20.01** Create native child process — CARRY-IN
- [ ] **20.02** Apply requested cwd — CARRY-IN
- [ ] **20.03** Inject environment block — CARRY-IN

### Production release / services

- [ ] **30.04** Compile independent C++17 tests — CARRY-IN
- [ ] **30.05** Register complete CTest suite — CARRY-IN
- [ ] **30.06** Retain JUnit and failure logs — CARRY-IN

### REAP / REAPSELF

- [ ] **10.01** Freeze CPU range-coder golden vectors — RECHECK
- [ ] **10.02** Validate Fenwick update arithmetic — RECHECK
- [ ] **10.03** Match Fenwick rescale threshold — RECHECK

### Deep2 / native compute

- [ ] **09.04** Implement safe expert GEMV dispatch — CARRY-IN
- [ ] **09.05** Verify routing permutation — CARRY-IN
- [ ] **09.06** Implement bounded dispatch batching — CARRY-IN

### Beaconism / residency

- [ ] **03.10** Reject device-unsafe placement after quarantine — RECHECK
- [ ] **03.11** Recover only drained device generations — RECHECK
- [ ] **03.12** Track cross-GPU ownership and transfers — RECHECK

## Batch 130 — Primary (15 actions)

### Expanded IDE / tools

- [ ] **20.04** Write stdin reliably — CARRY-IN
- [ ] **20.05** Capture stdout — CARRY-IN
- [ ] **20.06** Capture stderr — CARRY-IN

### Expanded IDE / tools

- [ ] **20.07** Report exact exit code — CARRY-IN
- [ ] **20.08** Support Unicode output — CARRY-IN
- [ ] **20.09** Cancel active command — CARRY-IN

### Original architecture / runtime

- [ ] **04.07** Exclude archived linker stubs — RECHECK
- [ ] **04.08** Validate model architecture metadata — RECHECK
- [ ] **04.09** Connect canonical REAP ROM loader — RECHECK

### Production release / services

- [ ] **31.01** Record model loading cold time — CARRY-IN
- [ ] **31.02** Record REAPSELF package loading time — CARRY-IN
- [ ] **31.03** Measure cold prefill TPS — CARRY-IN

### REAP / REAPSELF

- [ ] **10.04** Verify initial range-code bytes — RECHECK
- [ ] **10.05** Verify cumulative model lookup — RECHECK
- [ ] **10.06** Verify bitstream termination — RECHECK

## Batch 131 — Kicker (15 actions)

### Expanded IDE / tools

- [ ] **21.01** Load HTTPS site — CARRY-IN
- [ ] **21.02** Handle certificate errors — CARRY-IN
- [ ] **21.03** Navigate forward/back — CARRY-IN

### Beaconism / residency

- [ ] **03.13** Prove no memoryless host-to-GPU spill — RECHECK
- [ ] **03.14** Stress concurrent session acquire/release — RECHECK
- [ ] **03.15** Certify live R9700/RX7800XT memory bounds — RECHECK

### Original architecture / runtime

- [ ] **04.10** Connect native emulator execution — RECHECK
- [ ] **04.11** Verify MASM symbol ownership — RECHECK
- [ ] **04.12** Connect GPU tensor consumption — RECHECK

### Deep2 / native compute

- [ ] **12.01** Choose deterministic scalar baseline — CARRY-IN
- [ ] **12.02** Validate Q4_K unpacking — CARRY-IN
- [ ] **12.03** Validate Q6_K unpacking — CARRY-IN

### Production release / services

- [ ] **31.04** Measure warm prefill TPS — CARRY-IN
- [ ] **31.05** Measure sustained decode TPS — CARRY-IN
- [ ] **31.06** Record RAM/VRAM peak — CARRY-IN

## Batch 132 — Kicker (15 actions)

### Expanded IDE / tools

- [ ] **21.04** Expose DOM title — CARRY-IN
- [ ] **21.05** Expose DOM body — CARRY-IN
- [ ] **21.06** Implement limited JS bridge — CARRY-IN

### Deep2 / native compute

- [ ] **12.04** Validate MXFP4 decoding — CARRY-IN
- [ ] **12.05** Verify norm operations — CARRY-IN
- [ ] **12.06** Verify attention score and softmax — CARRY-IN

### Beaconism / residency

- [ ] **11.04** Avoid duplicate tensor uploads — RECHECK
- [ ] **11.05** Bind KV buffers to owning device — RECHECK
- [ ] **11.06** Synchronize cross-device transfers — RECHECK

### Original architecture / runtime

- [ ] **04.13** Verify CPU/GPU architecture parity — RECHECK
- [ ] **04.14** Test source-independent runtime reload — RECHECK
- [ ] **04.15** Produce original architecture runtime certificate — RECHECK

### REAP / REAPSELF

- [ ] **10.07** Validate GPU block offsets — RECHECK
- [ ] **10.08** Reject truncated block transfer — RECHECK
- [ ] **10.09** Handle GPU decoder cancellation — RECHECK

## Batch 133 — Kicker (15 actions)

### Expanded IDE / tools

- [ ] **21.07** Prevent cross-origin leakage — CARRY-IN
- [ ] **21.08** Cancel navigation — CARRY-IN
- [ ] **21.09** Handle offline mode — CARRY-IN

### REAP / REAPSELF

- [ ] **10.10** Compare all entropy blocks to CPU — RECHECK
- [ ] **10.11** Investigate historical 563/566 failures — RECHECK
- [ ] **10.12** Prohibit silent CPU fallback in certified path — RECHECK

### Deep2 / native compute

- [ ] **15.01** Identify supported dense GPT model — CARRY-IN
- [ ] **15.02** Identify Llama/Qwen attention — CARRY-IN
- [ ] **15.03** Identify Nemotron hybrid blocks — CARRY-IN

### Beaconism / residency

- [ ] **11.07** Track command-buffer ownership — RECHECK
- [ ] **11.08** Test draft/target split — RECHECK
- [ ] **11.09** Test device-specific quarantine — RECHECK

### Original architecture / runtime

- [ ] **14.04** Handle Harmony and plain templates — RECHECK
- [ ] **14.05** Verify token-to-byte decode — RECHECK
- [ ] **14.06** Handle split UTF-8 sequences — RECHECK

## Batch 134 — Kicker (15 actions)

### Expanded IDE / tools

- [ ] **22.01** Capture fresh screen frame — CARRY-IN
- [ ] **22.02** Authenticate capture session — CARRY-IN
- [ ] **22.03** Enforce user action permissions — CARRY-IN

### Production release / services

- [ ] **06.04** Check artifact length, checksum and mutation — RECHECK
- [ ] **06.05** Preserve failed-job logs — RECHECK
- [ ] **06.06** Generate CTest JUnit artifacts — RECHECK

### REAP / REAPSELF

- [ ] **10.13** Reduce decoded host staging — RECHECK
- [ ] **10.14** Verify GPU lease handoff — RECHECK
- [ ] **10.15** Publish full-parity entropy receipt — RECHECK

### Deep2 / native compute

- [ ] **15.04** Identify GPT-OSS MoE — CARRY-IN
- [ ] **15.05** Identify SSM/Mamba topology — CARRY-IN
- [ ] **15.06** Validate tensor-name mapping — CARRY-IN

### Beaconism / residency

- [ ] **11.10** Rebalance after device loss — RECHECK
- [ ] **11.11** Verify single-GPU fallback quality — RECHECK
- [ ] **11.12** Run concurrent agent decode — RECHECK

## Batch 135 — Kicker (15 actions)

### Expanded IDE / tools

- [ ] **22.04** Reject stale screenshot — CARRY-IN
- [ ] **22.05** Preserve monitor geometry — CARRY-IN
- [ ] **22.06** Calibrate DPI scaling — CARRY-IN

### Expanded IDE / tools

- [ ] **22.07** Support multi-monitor coordinates — CARRY-IN
- [ ] **22.08** Connect actual vision model — CARRY-IN
- [ ] **22.09** Generate structured observation — CARRY-IN

### Production release / services

- [ ] **06.07** Build Win32 native Release cleanly — RECHECK
- [ ] **06.08** Build Linux reference closure targets — RECHECK
- [ ] **06.09** Detect unresolved symbols and no-op stubs — RECHECK

### Original architecture / runtime

- [ ] **14.07** Reject invalid continuation bytes — RECHECK
- [ ] **14.08** Handle cancellation mid-codepoint — RECHECK
- [ ] **14.09** Apply EOS and stop sequences — RECHECK

### REAP / REAPSELF

- [ ] **24.04** Preserve reconstruction metadata — RECHECK
- [ ] **24.05** Validate physical offsets — RECHECK
- [ ] **24.06** Verify ROM manifest checksum — RECHECK

## Batch 136 — Kicker (15 actions)

### Expanded IDE / tools

- [ ] **23.01** Locate canonical Sunshine implementation — CARRY-IN
- [ ] **23.02** Identify build target — CARRY-IN
- [ ] **23.03** Link native IDE command — CARRY-IN

### Original architecture / runtime

- [ ] **14.10** Prevent duplicate streamed bytes — RECHECK
- [ ] **14.11** Verify server/client stream agreement — RECHECK
- [ ] **14.12** Compare reference token IDs — RECHECK

### Production release / services

- [ ] **06.10** Build independently reproducible package — RECHECK
- [ ] **06.11** Inventory shipping binary dependencies — RECHECK
- [ ] **06.12** Capture dual-GPU hardware receipts — RECHECK

### Deep2 / native compute

- [ ] **15.07** Validate head count and GQA factors — CARRY-IN
- [ ] **15.08** Validate layer index bounds — CARRY-IN
- [ ] **15.09** Validate FFN dimensions — CARRY-IN

### Beaconism / residency

- [ ] **11.13** Measure dual-GPU throughput — RECHECK
- [ ] **11.14** Measure transfer overhead — RECHECK
- [ ] **11.15** Issue dual-GPU acceptance receipt — RECHECK

## Batch 137 — Kicker (15 actions)

### Expanded IDE / tools

- [ ] **23.04** Expose configuration surface — CARRY-IN
- [ ] **23.05** Start and stop engine safely — CARRY-IN
- [ ] **23.06** Validate capture/display pipeline — CARRY-IN

### Beaconism / residency

- [ ] **13.04** Validate prefill-to-decode handoff — RECHECK
- [ ] **13.05** Test per-token KV append — RECHECK
- [ ] **13.06** Test attention over cached keys — RECHECK

### Original architecture / runtime

- [ ] **14.13** Test troublesome model templates — RECHECK
- [ ] **14.14** Run long Unicode generation — RECHECK
- [ ] **14.15** Publish tokenizer acceptance — RECHECK

### Production release / services

- [ ] **06.13** Perform clean-machine installer smoke — RECHECK
- [ ] **06.14** Freeze signed release manifest and hashes — RECHECK
- [ ] **06.15** Publish only after all mandatory gates PASS — RECHECK

### REAP / REAPSELF

- [ ] **24.07** Reject corrupt ROM input — RECHECK
- [ ] **24.08** Support stream-only ROM loader — RECHECK
- [ ] **24.09** Map ROM architecture — RECHECK

## Batch 138 — Kicker (15 actions)

### Expanded IDE / tools

- [ ] **23.07** Validate input routing — CARRY-IN
- [ ] **23.08** Constrain network exposure — CARRY-IN
- [ ] **23.09** Authenticate sessions — CARRY-IN

### Deep2 / native compute

- [ ] **02.07** Complete SSM causal convolution — RECHECK
- [ ] **02.08** Complete SSM recurrent update — RECHECK
- [ ] **02.09** Complete gated attention parity — RECHECK

### Beaconism / residency

- [ ] **13.07** Test cache layout across GQA heads — RECHECK
- [ ] **13.08** Handle cancellation cleanup — RECHECK
- [ ] **13.09** Handle unload/reload cleanup — RECHECK

### Original architecture / runtime

- [ ] **25.04** Implement CPU/device register abstraction — RECHECK
- [ ] **25.05** Decode valid instructions — RECHECK
- [ ] **25.06** Trap invalid instructions — RECHECK

### Production release / services

- [ ] **16.07** Enforce concurrent request admission — RECHECK
- [ ] **16.08** Reject oversized payloads — RECHECK
- [ ] **16.09** Bound worker threads — RECHECK

## Batch 139 — Kicker (15 actions)

### Expanded IDE / tools

- [ ] **28.01** Initialize native TTS backend — CARRY-IN
- [ ] **28.02** Enumerate installed voices — CARRY-IN
- [ ] **28.03** Select requested voice — CARRY-IN

### REAP / REAPSELF

- [ ] **24.10** Connect REAPSELF records — RECHECK
- [ ] **24.11** Connect Deep2 runtime — RECHECK
- [ ] **24.12** Support format migration — RECHECK

### Deep2 / native compute

- [ ] **02.10** Enable safe native Vulkan MoE routing — RECHECK
- [ ] **02.11** Prove persistent KV read/write ownership — RECHECK
- [ ] **02.12** Verify multistep prefill-to-decode parity — RECHECK

### Beaconism / residency

- [ ] **13.10** Verify truncated-context policy — RECHECK
- [ ] **13.11** Verify dual-GPU KV owner — RECHECK
- [ ] **13.12** Test 100K-token metadata bounds — RECHECK

### Original architecture / runtime

- [ ] **25.07** Validate resource bounds — RECHECK
- [ ] **25.08** Test deterministic execution — RECHECK
- [ ] **25.09** Expose step/run/pause API — RECHECK

## Batch 140 — Kicker (15 actions)

### Expanded IDE / tools

- [ ] **28.04** Normalize UTF-8 input — CARRY-IN
- [ ] **28.05** Handle punctuation and pauses — CARRY-IN
- [ ] **28.06** Stream synthesized samples — CARRY-IN

### Expanded IDE / tools

- [ ] **28.07** Cancel synthesis — CARRY-IN
- [ ] **28.08** Reject empty text — CARRY-IN
- [ ] **28.09** Handle lost output device — CARRY-IN

### Production release / services

- [ ] **16.10** Provide model load/unload feedback — RECHECK
- [ ] **16.11** Enforce authentication on exposed ports — RECHECK
- [ ] **16.12** Validate tool-call responses — RECHECK

### REAP / REAPSELF

- [ ] **24.13** Prove exact reconstruction where promised — RECHECK
- [ ] **24.14** Test memory-bounded ROM decode — RECHECK
- [ ] **24.15** Publish ROM certification — RECHECK

### Deep2 / native compute

- [ ] **02.13** Sustain dual-GPU decoding without fallback — RECHECK
- [ ] **02.14** Measure decode TPS and memory at fixed SHA — RECHECK
- [ ] **02.15** Issue R19/R20 native runtime acceptance receipts — RECHECK
