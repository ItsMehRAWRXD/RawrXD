# RawrXD Wave 19 — batches 161–180: implementation and runtime closure

Production checkpoint observed: `2827d86298c7b6a283bb3f3e9da2e726eb472249`; master text pinned to `2827d86298c7b6a283bb3f3e9da2e726eb472249`. This wave is 10 primary plus 10 kicker batches of 15 actions each. 165 canonical IDs not in Wave 18 plus 135 explicit rechecks; the union covers all 465 master IDs. These are scheduled actions, not 300 additional unique requirements or completed implementations.

## Verified source and test progress

- #213: reconciliation `ad917164f1e35da9f67e21d47aeb7b2c1bbb016e` preserves 40 newer upstream commits and five MoE source/test/workflow files. Portable regression executed with GCC 14.2.0, `-std=c++17 -O2 -DNDEBUG -Wall -Wextra -Wpedantic -Werror`, on exact GitHub blobs (header `5b2a6d365f78c86a93f77c358d31f8f48c56ead6`, test `0a36e291e046960f9dd711f5452fd167f2912773`). Exit 0; output `DEEP2_MOE_ROUTE_CONTRACT_FAILURES=0`. Twelve portable checks passed. Windows-only legacy rejection test was excluded; actual model gate projection, expert execution, GPU parity and production integration remain unverified.
- #190: corrected original-launcher static test blob `50597aa29203aaffb984b8cf626a55ffb24fab5f` is identical upstream at 2827d862. Actual interactive GUI lifecycle remains outstanding.
- #206: workflow and both test blobs identical upstream; 17,335-character device range/assembly section from decodeRangeToDevice through before ScratchLease is identical. Whole codec header differs, so preserve newer upstream header and audit any remaining unique changes rather than copy it wholesale. Native GPU acceptance not demonstrated.
- Continue with actual integration and runtime execution, not duplicate source replay. #208/#210 portable release overlap requires consolidation; #215 release evidence review; #209 stale-ref diagnostics; #200/#198 Beaconism ownership; #203 editor/launcher. Freeze a candidate SHA for tests without forbidding parallel feature work. No force pushes or fabricated PASS receipts.

## Allocation and execution

- REAP / REAPSELF: 48 (12 carry-in, 36 rechecks)
- Deep2 / native compute: 48 (39 carry-in, 9 rechecks)
- Beaconism / residency: 45 (9 carry-in, 36 rechecks)
- Original architecture / runtime: 42 (9 carry-in, 33 rechecks)
- Expanded IDE / tools: 69 (69 carry-in, 0 rechecks)
- Production release / services: 48 (27 carry-in, 21 rechecks)

Five groups of three per batch; three batches allocate two groups to Expanded IDE so all omitted IDs are included. For each item inspect active production call sites, implement missing behavior, run positive and negative tests, record exact SHA and actual output, and attach real model/GPU/GUI evidence where applicable. Do not check boxes until evidence exists. Report blocked explicitly. Keep the [465-target master](./31_batch_465_target_ledger_20261207.md), [36-subsystem definition](./36_subsystem_backend_definition_of_done_20261207.md), and [48-obligation Beaconism/backend exit matrix](./complete_ide_subsystem_and_backend_exit_matrix_20261207.md) authoritative.

## Batch 161 — Primary (15 actions)

### Expanded IDE / tools — Expanded IDE

- [ ] **05.04** Recover UTF-8 and unsaved document sessions — CARRY-IN
- [ ] **05.05** Test canonical GUI launcher from clean checkout — CARRY-IN
- [ ] **05.06** Run Win32 terminal lifecycle smoke — CARRY-IN

### REAP / REAPSELF — REAPSELF

- [ ] **01.07** Prove range-entropy decoder exactness — CARRY-IN
- [ ] **01.08** Verify GPU Fenwick decoder against CPU on every record — CARRY-IN
- [ ] **01.09** Reject corrupt record before output publication — CARRY-IN

### Deep2 / native compute — Deep2

- [ ] **02.04** Verify Q4_K lm_head GEMV parity — CARRY-IN
- [ ] **02.05** Verify Q6_K dequant/GEMV parity — CARRY-IN
- [ ] **02.06** Verify MXFP4 router/expert parity — CARRY-IN

### Production release / services — Production Release

- [ ] **06.07** Build Win32 native Release cleanly — CARRY-IN
- [ ] **06.08** Build Linux reference closure targets — CARRY-IN
- [ ] **06.09** Detect unresolved symbols and no-op stubs — CARRY-IN

### Beaconism / residency — Dual GPU Placement

- [ ] **11.07** Track command-buffer ownership — CARRY-IN
- [ ] **11.08** Test draft/target split — CARRY-IN
- [ ] **11.09** Test device-specific quarantine — CARRY-IN

## Batch 162 — Primary (15 actions)

### Expanded IDE / tools — Expanded IDE

- [ ] **05.07** Run DAP launch/step/stop smoke — CARRY-IN
- [ ] **05.08** Verify browser HTTPS and DOM — CARRY-IN
- [ ] **05.09** Verify workspace indexing and file search — CARRY-IN

### Production release / services — Local API Server

- [ ] **16.04** Validate chat template selection — CARRY-IN
- [ ] **16.05** Stream valid SSE events — CARRY-IN
- [ ] **16.06** Handle cancellation/disconnect — CARRY-IN

### REAP / REAPSELF — GPU Entropy Decoder

- [ ] **10.07** Validate GPU block offsets — CARRY-IN
- [ ] **10.08** Reject truncated block transfer — CARRY-IN
- [ ] **10.09** Handle GPU decoder cancellation — CARRY-IN

### Deep2 / native compute — Deep2

- [ ] **02.07** Complete SSM causal convolution — CARRY-IN
- [ ] **02.08** Complete SSM recurrent update — CARRY-IN
- [ ] **02.09** Complete gated attention parity — CARRY-IN

### Beaconism / residency — KV Cache & Sessions

- [ ] **13.07** Test cache layout across GQA heads — CARRY-IN
- [ ] **13.08** Handle cancellation cleanup — CARRY-IN
- [ ] **13.09** Handle unload/reload cleanup — CARRY-IN

## Batch 163 — Primary (15 actions)

### Expanded IDE / tools — Agentic Runtime

- [ ] **18.04** Track per-agent conversation — CARRY-IN
- [ ] **18.05** Constrain tool recursion — CARRY-IN
- [ ] **18.06** Capture stdout/stderr separately — CARRY-IN

### Production release / services — Local API Server

- [ ] **16.07** Enforce concurrent request admission — CARRY-IN
- [ ] **16.08** Reject oversized payloads — CARRY-IN
- [ ] **16.09** Bound worker threads — CARRY-IN

### REAP / REAPSELF — REAP Model ROM

- [ ] **24.07** Reject corrupt ROM input — CARRY-IN
- [ ] **24.08** Support stream-only ROM loader — CARRY-IN
- [ ] **24.09** Map ROM architecture — CARRY-IN

### Deep2 / native compute — Vulkan Q4/Q6 GEMV

- [ ] **07.04** Verify Q4_K block-wise dot products — CARRY-IN
- [ ] **07.05** Validate Q6_K scales and zero points — CARRY-IN
- [ ] **07.06** Compare Vulkan GEMV output to scalar CPU — CARRY-IN

### Original architecture / runtime — Tokenizer & Streaming

- [ ] **14.07** Reject invalid continuation bytes — CARRY-IN
- [ ] **14.08** Handle cancellation mid-codepoint — CARRY-IN
- [ ] **14.09** Apply EOS and stop sequences — CARRY-IN

## Batch 164 — Primary (15 actions)

### Expanded IDE / tools — Agentic Runtime

- [ ] **18.07** Return exact process exit code — CARRY-IN
- [ ] **18.08** Apply tool-call timeout — CARRY-IN
- [ ] **18.09** Cancel spawned commands — CARRY-IN

### Original architecture / runtime — Universal Emulator

- [ ] **25.07** Validate resource bounds — CARRY-IN
- [ ] **25.08** Test deterministic execution — CARRY-IN
- [ ] **25.09** Expose step/run/pause API — CARRY-IN

### Production release / services — Colibri Provider

- [ ] **17.04** Forward generation request — CARRY-IN
- [ ] **17.05** Receive streaming SSE — CARRY-IN
- [ ] **17.06** Handle empty chunks — CARRY-IN

### REAP / REAPSELF — Canonical Model Loader

- [ ] **26.07** Validate tokenizer compatibility — CARRY-IN
- [ ] **26.08** Determine architecture — CARRY-IN
- [ ] **26.09** Choose CPU/Vulkan backend — CARRY-IN

### Deep2 / native compute — Vulkan Q4/Q6 GEMV

- [ ] **07.07** Bound shader dispatch dimensions — CARRY-IN
- [ ] **07.08** Reject zero-size dispatch — CARRY-IN
- [ ] **07.09** Test 5632-to-32000 lm_head geometry — CARRY-IN

## Batch 165 — Primary (15 actions)

### Expanded IDE / tools — Agentic Runtime

- [ ] **18.10** Prevent stale result reuse — CARRY-IN
- [ ] **18.11** Support workspace file operations — CARRY-IN
- [ ] **18.12** Support browser and debugger tools — CARRY-IN

### Beaconism / residency — Runtime Hotpatching

- [ ] **27.07** Reconstruct immutable base — CARRY-IN
- [ ] **27.08** Avoid patch ordering drift — CARRY-IN
- [ ] **27.09** Invalidate CPU cache — CARRY-IN

### Original architecture / runtime — Configuration & Crypto

- [ ] **29.07** Validate server endpoints — CARRY-IN
- [ ] **29.08** Migrate old configuration — CARRY-IN
- [ ] **29.09** Inventory Carmilla cipher algorithm — CARRY-IN

### Production release / services — Colibri Provider

- [ ] **17.07** Handle malformed JSON chunks — CARRY-IN
- [ ] **17.08** Cancel in-flight request — CARRY-IN
- [ ] **17.09** Reconnect after transport loss — CARRY-IN

### REAP / REAPSELF — REAPSELF

- [ ] **01.01** Prove package-only reconstruction with original GGUF absent — RECHECK
- [ ] **01.02** Confirm RAW and ZERO codec byte parity — RECHECK
- [ ] **01.03** Confirm CONSTANT and REPEAT codec byte parity — RECHECK

## Batch 166 — Primary (15 actions)

### Expanded IDE / tools — Debug Adapter

- [ ] **19.04** Verify conditional breakpoint handling — CARRY-IN
- [ ] **19.05** Step over — CARRY-IN
- [ ] **19.06** Step into — CARRY-IN

### Expanded IDE / tools — Debug Adapter

- [ ] **19.07** Step out — CARRY-IN
- [ ] **19.08** Pause and continue — CARRY-IN
- [ ] **19.09** Inspect stack frames — CARRY-IN

### Deep2 / native compute — SSM/Mamba Kernels

- [ ] **08.04** Verify convolution padding boundaries — CARRY-IN
- [ ] **08.05** Verify recurrent scan state — CARRY-IN
- [ ] **08.06** Handle state reset on new request — CARRY-IN

### Beaconism / residency — Beaconism

- [ ] **03.01** Enforce generation-qualified admission/release — RECHECK
- [ ] **03.02** Reject stale/double lease release — RECHECK
- [ ] **03.03** Coalesce same-tensor concurrent acquisitions — RECHECK

### Original architecture / runtime — Original Architecture

- [ ] **04.01** Use actual immutable file-backed tensor bytes — RECHECK
- [ ] **04.02** Enforce transactional patch publication — RECHECK
- [ ] **04.03** Reconstruct base before patch reapply — RECHECK

## Batch 167 — Primary (15 actions)

### Expanded IDE / tools — Debug Adapter

- [ ] **19.10** Inspect variables and threads — CARRY-IN
- [ ] **19.11** Capture debugger stdout/stderr — CARRY-IN
- [ ] **19.12** Propagate target exit status — CARRY-IN

### REAP / REAPSELF — REAPSELF

- [ ] **01.04** Confirm DICTIONARY reference bounds — RECHECK
- [ ] **01.05** Confirm BITPACK and DELTA parity — RECHECK
- [ ] **01.06** Confirm RLE and LZ parity — RECHECK

### Deep2 / native compute — SSM/Mamba Kernels

- [ ] **08.07** Reject state dimension overflow — CARRY-IN
- [ ] **08.08** Support chunked prefill — CARRY-IN
- [ ] **08.09** Support token-by-token decode — CARRY-IN

### Beaconism / residency — Beaconism

- [ ] **03.04** Preserve pinned residency through eviction — RECHECK
- [ ] **03.05** Bound prefetch queue and cancellation — RECHECK
- [ ] **03.06** Drain shutdown futures before destruction — RECHECK

### Production release / services — CI, Stubs & Packaging

- [ ] **30.04** Compile independent C++17 tests — CARRY-IN
- [ ] **30.05** Register complete CTest suite — CARRY-IN
- [ ] **30.06** Retain JUnit and failure logs — CARRY-IN

## Batch 168 — Primary (15 actions)

### Expanded IDE / tools — Integrated Terminal

- [ ] **20.04** Write stdin reliably — CARRY-IN
- [ ] **20.05** Capture stdout — CARRY-IN
- [ ] **20.06** Capture stderr — CARRY-IN

### Production release / services — CI, Stubs & Packaging

- [ ] **30.07** Enumerate linked native symbols — CARRY-IN
- [ ] **30.08** Identify reachable no-op stubs — CARRY-IN
- [ ] **30.09** Replace production placeholders — CARRY-IN

### REAP / REAPSELF — REAPSELF

- [ ] **01.10** Bound transient scratch workspace — RECHECK
- [ ] **01.11** Enforce host-only Beaconism admission in memoryless mode — RECHECK
- [ ] **01.12** Release generation-qualified reservations on every exit — RECHECK

### Deep2 / native compute — Native MoE Stability

- [ ] **09.04** Implement safe expert GEMV dispatch — CARRY-IN
- [ ] **09.05** Verify routing permutation — CARRY-IN
- [ ] **09.06** Implement bounded dispatch batching — CARRY-IN

### Beaconism / residency — Beaconism

- [ ] **03.07** Verify reentrant observer callbacks — RECHECK
- [ ] **03.08** Account RAM alignment and mapped bytes — RECHECK
- [ ] **03.09** Account external GPU reservations — RECHECK

## Batch 169 — Primary (15 actions)

### Expanded IDE / tools — Integrated Terminal

- [ ] **20.07** Report exact exit code — CARRY-IN
- [ ] **20.08** Support Unicode output — CARRY-IN
- [ ] **20.09** Cancel active command — CARRY-IN

### Original architecture / runtime — Original Architecture

- [ ] **04.04** Check patch toggle and removal rollback — RECHECK
- [ ] **04.05** Bound base-plus-patch-plus-staging memory — RECHECK
- [ ] **04.06** Resolve real native backend entrypoints — RECHECK

### Production release / services — Performance, Soak & Certification

- [ ] **31.04** Measure warm prefill TPS — CARRY-IN
- [ ] **31.05** Measure sustained decode TPS — CARRY-IN
- [ ] **31.06** Record RAM/VRAM peak — CARRY-IN

### REAP / REAPSELF — REAPSELF

- [ ] **01.13** Verify package identity and L2 checksums — RECHECK
- [ ] **01.14** Connect device-resident reconstruction to consumers — RECHECK
- [ ] **01.15** Produce reproducible standalone REAPSELF certificate — RECHECK

### Deep2 / native compute — Native MoE Stability

- [ ] **09.07** Synchronize expert output reduction — CARRY-IN
- [ ] **09.08** Recover from injected device loss — CARRY-IN
- [ ] **09.09** Quarantine only failing GPU — CARRY-IN

## Batch 170 — Primary (15 actions)

### Expanded IDE / tools — Integrated Terminal

- [ ] **20.10** Terminate orphan child — CARRY-IN
- [ ] **20.11** Resize terminal viewport — CARRY-IN
- [ ] **20.12** Select shell profile — CARRY-IN

### Original architecture / runtime — Original Architecture

- [ ] **04.07** Exclude archived linker stubs — RECHECK
- [ ] **04.08** Validate model architecture metadata — RECHECK
- [ ] **04.09** Connect canonical REAP ROM loader — RECHECK

### Beaconism / residency — Beaconism

- [ ] **03.10** Reject device-unsafe placement after quarantine — RECHECK
- [ ] **03.11** Recover only drained device generations — RECHECK
- [ ] **03.12** Track cross-GPU ownership and transfers — RECHECK

### Production release / services — Performance, Soak & Certification

- [ ] **31.07** Record GPU submissions per token — CARRY-IN
- [ ] **31.08** Measure cache hit ratio — CARRY-IN
- [ ] **31.09** Measure reconstruction throughput — CARRY-IN

### REAP / REAPSELF — GPU Entropy Decoder

- [ ] **10.01** Freeze CPU range-coder golden vectors — RECHECK
- [ ] **10.02** Validate Fenwick update arithmetic — RECHECK
- [ ] **10.03** Match Fenwick rescale threshold — RECHECK

## Batch 171 — Kicker (15 actions)

### Expanded IDE / tools — Browser & WebView

- [ ] **21.04** Expose DOM title — CARRY-IN
- [ ] **21.05** Expose DOM body — CARRY-IN
- [ ] **21.06** Implement limited JS bridge — CARRY-IN

### Beaconism / residency — Beaconism

- [ ] **03.13** Prove no memoryless host-to-GPU spill — RECHECK
- [ ] **03.14** Stress concurrent session acquire/release — RECHECK
- [ ] **03.15** Certify live R9700/RX7800XT memory bounds — RECHECK

### Original architecture / runtime — Original Architecture

- [ ] **04.10** Connect native emulator execution — RECHECK
- [ ] **04.11** Verify MASM symbol ownership — RECHECK
- [ ] **04.12** Connect GPU tensor consumption — RECHECK

### Deep2 / native compute — CPU Reference Backend

- [ ] **12.04** Validate MXFP4 decoding — CARRY-IN
- [ ] **12.05** Verify norm operations — CARRY-IN
- [ ] **12.06** Verify attention score and softmax — CARRY-IN

### Production release / services — Production Release

- [ ] **06.01** Parse-check release verification scripts — RECHECK
- [ ] **06.02** Reject certification without source SHA — RECHECK
- [ ] **06.03** Verify receipt-to-source identity — RECHECK

## Batch 172 — Kicker (15 actions)

### Expanded IDE / tools — Browser & WebView

- [ ] **21.07** Prevent cross-origin leakage — CARRY-IN
- [ ] **21.08** Cancel navigation — CARRY-IN
- [ ] **21.09** Handle offline mode — CARRY-IN

### Expanded IDE / tools — Browser & WebView

- [ ] **21.10** Dispose navigation callbacks — CARRY-IN
- [ ] **21.11** Isolate browser sessions — CARRY-IN
- [ ] **21.12** Invoke browser agent tool — CARRY-IN

### Deep2 / native compute — CPU Reference Backend

- [ ] **12.07** Verify RoPE positions — CARRY-IN
- [ ] **12.08** Verify MoE router and expert GEMV — CARRY-IN
- [ ] **12.09** Verify SSM state updates — CARRY-IN

### Beaconism / residency — Dual GPU Placement

- [ ] **11.01** Record exact physical GPU identities — RECHECK
- [ ] **11.02** Assign layers by available VRAM — RECHECK
- [ ] **11.03** Enforce per-device residency limits — RECHECK

### Original architecture / runtime — Original Architecture

- [ ] **04.13** Verify CPU/GPU architecture parity — RECHECK
- [ ] **04.14** Test source-independent runtime reload — RECHECK
- [ ] **04.15** Produce original architecture runtime certificate — RECHECK

## Batch 173 — Kicker (15 actions)

### Expanded IDE / tools — ScreenPilot Vision

- [ ] **22.04** Reject stale screenshot — CARRY-IN
- [ ] **22.05** Preserve monitor geometry — CARRY-IN
- [ ] **22.06** Calibrate DPI scaling — CARRY-IN

### REAP / REAPSELF — GPU Entropy Decoder

- [ ] **10.04** Verify initial range-code bytes — RECHECK
- [ ] **10.05** Verify cumulative model lookup — RECHECK
- [ ] **10.06** Verify bitstream termination — RECHECK

### Deep2 / native compute — Architecture Support Matrix

- [ ] **15.04** Identify GPT-OSS MoE — CARRY-IN
- [ ] **15.05** Identify SSM/Mamba topology — CARRY-IN
- [ ] **15.06** Validate tensor-name mapping — CARRY-IN

### Beaconism / residency — Dual GPU Placement

- [ ] **11.04** Avoid duplicate tensor uploads — RECHECK
- [ ] **11.05** Bind KV buffers to owning device — RECHECK
- [ ] **11.06** Synchronize cross-device transfers — RECHECK

### Original architecture / runtime — Tokenizer & Streaming

- [ ] **14.01** Parse tokenizer metadata safely — RECHECK
- [ ] **14.02** Validate vocabulary size — RECHECK
- [ ] **14.03** Preserve architecture special tokens — RECHECK

## Batch 174 — Kicker (15 actions)

### Expanded IDE / tools — ScreenPilot Vision

- [ ] **22.07** Support multi-monitor coordinates — CARRY-IN
- [ ] **22.08** Connect actual vision model — CARRY-IN
- [ ] **22.09** Generate structured observation — CARRY-IN

### Production release / services — Production Release

- [ ] **06.04** Check artifact length, checksum and mutation — RECHECK
- [ ] **06.05** Preserve failed-job logs — RECHECK
- [ ] **06.06** Generate CTest JUnit artifacts — RECHECK

### REAP / REAPSELF — GPU Entropy Decoder

- [ ] **10.10** Compare all entropy blocks to CPU — RECHECK
- [ ] **10.11** Investigate historical 563/566 failures — RECHECK
- [ ] **10.12** Prohibit silent CPU fallback in certified path — RECHECK

### Deep2 / native compute — Architecture Support Matrix

- [ ] **15.07** Validate head count and GQA factors — CARRY-IN
- [ ] **15.08** Validate layer index bounds — CARRY-IN
- [ ] **15.09** Validate FFN dimensions — CARRY-IN

### Beaconism / residency — Dual GPU Placement

- [ ] **11.10** Rebalance after device loss — RECHECK
- [ ] **11.11** Verify single-GPU fallback quality — RECHECK
- [ ] **11.12** Run concurrent agent decode — RECHECK

## Batch 175 — Kicker (15 actions)

### Expanded IDE / tools — ScreenPilot Vision

- [ ] **22.10** Plan bounded actions — CARRY-IN
- [ ] **22.11** Validate mouse coordinates — CARRY-IN
- [ ] **22.12** Validate keyboard action policy — CARRY-IN

### Production release / services — Production Release

- [ ] **06.10** Build independently reproducible package — RECHECK
- [ ] **06.11** Inventory shipping binary dependencies — RECHECK
- [ ] **06.12** Capture dual-GPU hardware receipts — RECHECK

### REAP / REAPSELF — GPU Entropy Decoder

- [ ] **10.13** Reduce decoded host staging — RECHECK
- [ ] **10.14** Verify GPU lease handoff — RECHECK
- [ ] **10.15** Publish full-parity entropy receipt — RECHECK

### Original architecture / runtime — Tokenizer & Streaming

- [ ] **14.04** Handle Harmony and plain templates — RECHECK
- [ ] **14.05** Verify token-to-byte decode — RECHECK
- [ ] **14.06** Handle split UTF-8 sequences — RECHECK

### Deep2 / native compute — Architecture Support Matrix

- [ ] **15.10** Reject unsupported metadata explicitly — CARRY-IN
- [ ] **15.11** Load known reference prompts — CARRY-IN
- [ ] **15.12** Compare CPU logits — CARRY-IN

## Batch 176 — Kicker (15 actions)

### Expanded IDE / tools — Sunshine Integration

- [ ] **23.04** Expose configuration surface — CARRY-IN
- [ ] **23.05** Start and stop engine safely — CARRY-IN
- [ ] **23.06** Validate capture/display pipeline — CARRY-IN

### Original architecture / runtime — Tokenizer & Streaming

- [ ] **14.10** Prevent duplicate streamed bytes — RECHECK
- [ ] **14.11** Verify server/client stream agreement — RECHECK
- [ ] **14.12** Compare reference token IDs — RECHECK

### Production release / services — Production Release

- [ ] **06.13** Perform clean-machine installer smoke — RECHECK
- [ ] **06.14** Freeze signed release manifest and hashes — RECHECK
- [ ] **06.15** Publish only after all mandatory gates PASS — RECHECK

### REAP / REAPSELF — REAP Model ROM

- [ ] **24.01** Version ROM format — RECHECK
- [ ] **24.02** Bind source model SHA — RECHECK
- [ ] **24.03** Enumerate stored tensors — RECHECK

### Beaconism / residency — Dual GPU Placement

- [ ] **11.13** Measure dual-GPU throughput — RECHECK
- [ ] **11.14** Measure transfer overhead — RECHECK
- [ ] **11.15** Issue dual-GPU acceptance receipt — RECHECK

## Batch 177 — Kicker (15 actions)

### Expanded IDE / tools — Sunshine Integration

- [ ] **23.07** Validate input routing — CARRY-IN
- [ ] **23.08** Constrain network exposure — CARRY-IN
- [ ] **23.09** Authenticate sessions — CARRY-IN

### Beaconism / residency — KV Cache & Sessions

- [ ] **13.01** Reset KV metadata on new request — RECHECK
- [ ] **13.02** Reject overflow at max position — RECHECK
- [ ] **13.03** Isolate concurrent session KV — RECHECK

### Original architecture / runtime — Tokenizer & Streaming

- [ ] **14.13** Test troublesome model templates — RECHECK
- [ ] **14.14** Run long Unicode generation — RECHECK
- [ ] **14.15** Publish tokenizer acceptance — RECHECK

### Production release / services — Local API Server

- [ ] **16.01** Bind loopback server lifecycle — RECHECK
- [ ] **16.02** Implement model listing — RECHECK
- [ ] **16.03** Validate completion request JSON — RECHECK

### REAP / REAPSELF — REAP Model ROM

- [ ] **24.04** Preserve reconstruction metadata — RECHECK
- [ ] **24.05** Validate physical offsets — RECHECK
- [ ] **24.06** Verify ROM manifest checksum — RECHECK

## Batch 178 — Kicker (15 actions)

### Expanded IDE / tools — Sunshine Integration

- [ ] **23.10** Handle reconnect — CARRY-IN
- [ ] **23.11** Handle display resolution change — CARRY-IN
- [ ] **23.12** Handle encoder failure — CARRY-IN

### Expanded IDE / tools — TTS Engine

- [ ] **28.04** Normalize UTF-8 input — CARRY-IN
- [ ] **28.05** Handle punctuation and pauses — CARRY-IN
- [ ] **28.06** Stream synthesized samples — CARRY-IN

### Deep2 / native compute — Deep2

- [ ] **02.01** Capture CPU reference prefill logits — RECHECK
- [ ] **02.02** Capture native prefill logits — RECHECK
- [ ] **02.03** Report first-divergent token/op — RECHECK

### Beaconism / residency — KV Cache & Sessions

- [ ] **13.04** Validate prefill-to-decode handoff — RECHECK
- [ ] **13.05** Test per-token KV append — RECHECK
- [ ] **13.06** Test attention over cached keys — RECHECK

### Original architecture / runtime — Universal Emulator

- [ ] **25.01** Define supported emulated targets — RECHECK
- [ ] **25.02** Load canonical emulator implementation — RECHECK
- [ ] **25.03** Implement memory address model — RECHECK

## Batch 179 — Kicker (15 actions)

### Expanded IDE / tools — TTS Engine

- [ ] **28.07** Cancel synthesis — CARRY-IN
- [ ] **28.08** Reject empty text — CARRY-IN
- [ ] **28.09** Handle lost output device — CARRY-IN

### REAP / REAPSELF — REAP Model ROM

- [ ] **24.10** Connect REAPSELF records — RECHECK
- [ ] **24.11** Connect Deep2 runtime — RECHECK
- [ ] **24.12** Support format migration — RECHECK

### Deep2 / native compute — Deep2

- [ ] **02.10** Enable safe native Vulkan MoE routing — RECHECK
- [ ] **02.11** Prove persistent KV read/write ownership — RECHECK
- [ ] **02.12** Verify multistep prefill-to-decode parity — RECHECK

### Production release / services — Local API Server

- [ ] **16.10** Provide model load/unload feedback — RECHECK
- [ ] **16.11** Enforce authentication on exposed ports — RECHECK
- [ ] **16.12** Validate tool-call responses — RECHECK

### Beaconism / residency — KV Cache & Sessions

- [ ] **13.10** Verify truncated-context policy — RECHECK
- [ ] **13.11** Verify dual-GPU KV owner — RECHECK
- [ ] **13.12** Test 100K-token metadata bounds — RECHECK

## Batch 180 — Kicker (15 actions)

### Expanded IDE / tools — TTS Engine

- [ ] **28.10** Recover after TTS failure — CARRY-IN
- [ ] **28.11** Release audio buffers — CARRY-IN
- [ ] **28.12** Expose IDE UI control — CARRY-IN

### Production release / services — Local API Server

- [ ] **16.13** Handle request timeouts — RECHECK
- [ ] **16.14** Run sustained 100-client test — RECHECK
- [ ] **16.15** Publish server compatibility receipt — RECHECK

### REAP / REAPSELF — REAP Model ROM

- [ ] **24.13** Prove exact reconstruction where promised — RECHECK
- [ ] **24.14** Test memory-bounded ROM decode — RECHECK
- [ ] **24.15** Publish ROM certification — RECHECK

### Deep2 / native compute — Deep2

- [ ] **02.13** Sustain dual-GPU decoding without fallback — RECHECK
- [ ] **02.14** Measure decode TPS and memory at fixed SHA — RECHECK
- [ ] **02.15** Issue R19/R20 native runtime acceptance receipts — RECHECK

### Original architecture / runtime — Universal Emulator

- [ ] **25.04** Implement CPU/device register abstraction — RECHECK
- [ ] **25.05** Decode valid instructions — RECHECK
- [ ] **25.06** Trap invalid instructions — RECHECK
