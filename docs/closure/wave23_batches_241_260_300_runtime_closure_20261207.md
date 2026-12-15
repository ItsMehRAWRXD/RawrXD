# Wave 23 — batches 241–260: implementation and runtime closure

Pinned production source `2827d86298c7b6a283bb3f3e9da2e726eb472249`. Ten primary and ten kicker batches of 15 actions: 165 canonical IDs omitted from Wave 22 plus 135 explicit rechecks. Union of both waves: all 465 canonical requirements. These are scheduled actions, not new unique requirements or completed implementations. Five groups of three per batch; four batches allocate two groups to Expanded IDE.

## Current implementation and integration priorities

- #248 commit `c6f49b3e1f8fd7fa93baf4482c828903ae3af764`: invalid recurrent output immediately revokes productionDecodePath, not only hybrid seal; four additional regression assertions verify sticky failure across callbacks and forward entry, and reset recovery. Existing thread-local and architecture-specific witness logic preserved. No native test pass asserted.
- #245 adds ResidencyManager eviction accounting checks; #237 adds external GPU reservations and combined totals; #226 adds concurrent acquisition tests; #242 and #200 overlap on elastic placement. Consolidate unique changes against a pinned base, wire actual external owners, audit generation-free callers (#198), ensure independent consumer/dispatch identity and physical fence retirement. Do not mistake accounting tests for GPU allocation evidence.
- #213, #223, #228, #248: integrate model-derived MoE routing and prompt/witness lifecycle without losing newer architecture fixes. Complete actual SSM convolution, recurrence, expert compute and sustained numerical parity. #218 diagnoses moving refs but is not a merge lock.
- #190/#230/#231/#235/#239/#240: consolidate original launcher and receipt/PE fixes, execute actual historical STARTUP.ps1 against native Windows Release binary and verify graceful exit. No static/fixture proof substitutes for real GUI execution.
- REAPSELF #206 reconstruction region previously matched upstream; GPU entropy parity and zero-copy runtime consumers remain open. #215/#221/#222 release evidence requires real common-SHA build, test and artifact receipts.
- Production branch has not advanced at the initial inspection. Prioritize integration of existing branches, failing tests and actual runtime closure; do not create another competing implementation branch.

## Allocation

- REAP / REAPSELF: 48 (9 carry-in, 39 rechecks)
- Deep2 / native compute: 48 (39 carry-in, 9 rechecks)
- Beaconism / residency: 45 (9 carry-in, 36 rechecks)
- Original architecture / runtime: 42 (12 carry-in, 30 rechecks)
- Expanded IDE / tools: 72 (72 carry-in, 0 rechecks)
- Production release / services: 45 (24 carry-in, 21 rechecks)

Every action requires inspection of active implementation/call sites, missing source changes, named positive/negative tests, exact-SHA output, and real runtime/device/desktop evidence where applicable. Mark failures and blockers explicitly. No checkbox is checked by document creation. The [465-target master](./31_batch_465_target_ledger_20261207.md), [36-subsystem definition](./36_subsystem_backend_definition_of_done_20261207.md) and [Beaconism/backend exit matrix](./complete_ide_subsystem_and_backend_exit_matrix_20261207.md) remain authoritative.

## Batch 241 — Primary (15 actions)

### Expanded IDE / tools — Expanded IDE

- [ ] **05.01** Preserve dirty-state across failed save — CARRY-IN
- [ ] **05.02** Restore active tab selection on load failure — CARRY-IN
- [ ] **05.03** Validate all tab identity boundaries — CARRY-IN

### REAP / REAPSELF — REAPSELF

- [ ] **01.04** Confirm DICTIONARY reference bounds — CARRY-IN
- [ ] **01.05** Confirm BITPACK and DELTA parity — CARRY-IN
- [ ] **01.06** Confirm RLE and LZ parity — CARRY-IN

### Deep2 / native compute — Deep2

- [ ] **02.01** Capture CPU reference prefill logits — CARRY-IN
- [ ] **02.02** Capture native prefill logits — CARRY-IN
- [ ] **02.03** Report first-divergent token/op — CARRY-IN

### Beaconism / residency — Dual GPU Placement

- [ ] **11.04** Avoid duplicate tensor uploads — CARRY-IN
- [ ] **11.05** Bind KV buffers to owning device — CARRY-IN
- [ ] **11.06** Synchronize cross-device transfers — CARRY-IN

### Production release / services — Production Release

- [ ] **06.04** Check artifact length, checksum and mutation — CARRY-IN
- [ ] **06.05** Preserve failed-job logs — CARRY-IN
- [ ] **06.06** Generate CTest JUnit artifacts — CARRY-IN

## Batch 242 — Primary (15 actions)

### Expanded IDE / tools — Expanded IDE

- [ ] **05.04** Recover UTF-8 and unsaved document sessions — CARRY-IN
- [ ] **05.05** Test canonical GUI launcher from clean checkout — CARRY-IN
- [ ] **05.06** Run Win32 terminal lifecycle smoke — CARRY-IN

### REAP / REAPSELF — REAP Model ROM

- [ ] **24.04** Preserve reconstruction metadata — CARRY-IN
- [ ] **24.05** Validate physical offsets — CARRY-IN
- [ ] **24.06** Verify ROM manifest checksum — CARRY-IN

### Deep2 / native compute — Deep2

- [ ] **02.04** Verify Q4_K lm_head GEMV parity — CARRY-IN
- [ ] **02.05** Verify Q6_K dequant/GEMV parity — CARRY-IN
- [ ] **02.06** Verify MXFP4 router/expert parity — CARRY-IN

### Production release / services — Local API Server

- [ ] **16.01** Bind loopback server lifecycle — CARRY-IN
- [ ] **16.02** Implement model listing — CARRY-IN
- [ ] **16.03** Validate completion request JSON — CARRY-IN

### Beaconism / residency — KV Cache & Sessions

- [ ] **13.04** Validate prefill-to-decode handoff — CARRY-IN
- [ ] **13.05** Test per-token KV append — CARRY-IN
- [ ] **13.06** Test attention over cached keys — CARRY-IN

## Batch 243 — Primary (15 actions)

### Expanded IDE / tools — Expanded IDE

- [ ] **05.07** Run DAP launch/step/stop smoke — CARRY-IN
- [ ] **05.08** Verify browser HTTPS and DOM — CARRY-IN
- [ ] **05.09** Verify workspace indexing and file search — CARRY-IN

### REAP / REAPSELF — Canonical Model Loader

- [ ] **26.04** Select REAPSELF package — CARRY-IN
- [ ] **26.05** Select ROM image — CARRY-IN
- [ ] **26.06** Validate container metadata — CARRY-IN

### Deep2 / native compute — Vulkan Q4/Q6 GEMV

- [ ] **07.01** Enumerate R9700 and RX7800XT physical adapters — CARRY-IN
- [ ] **07.02** Verify PCI and vendor identity — CARRY-IN
- [ ] **07.03** Validate Q4_K packed block geometry — CARRY-IN

### Original architecture / runtime — Original Architecture

- [ ] **04.04** Check patch toggle and removal rollback — CARRY-IN
- [ ] **04.05** Bound base-plus-patch-plus-staging memory — CARRY-IN
- [ ] **04.06** Resolve real native backend entrypoints — CARRY-IN

### Production release / services — Local API Server

- [ ] **16.04** Validate chat template selection — CARRY-IN
- [ ] **16.05** Stream valid SSE events — CARRY-IN
- [ ] **16.06** Handle cancellation/disconnect — CARRY-IN

## Batch 244 — Primary (15 actions)

### Expanded IDE / tools — Agentic Runtime

- [ ] **18.01** Validate tool schema — CARRY-IN
- [ ] **18.02** Check tool permission policy — CARRY-IN
- [ ] **18.03** Bind authorized model endpoint — CARRY-IN

### Original architecture / runtime — Tokenizer & Streaming

- [ ] **14.04** Handle Harmony and plain templates — CARRY-IN
- [ ] **14.05** Verify token-to-byte decode — CARRY-IN
- [ ] **14.06** Handle split UTF-8 sequences — CARRY-IN

### REAP / REAPSELF — REAPSELF

- [ ] **01.01** Prove package-only reconstruction with original GGUF absent — RECHECK
- [ ] **01.02** Confirm RAW and ZERO codec byte parity — RECHECK
- [ ] **01.03** Confirm CONSTANT and REPEAT codec byte parity — RECHECK

### Deep2 / native compute — Vulkan Q4/Q6 GEMV

- [ ] **07.04** Verify Q4_K block-wise dot products — CARRY-IN
- [ ] **07.05** Validate Q6_K scales and zero points — CARRY-IN
- [ ] **07.06** Compare Vulkan GEMV output to scalar CPU — CARRY-IN

### Beaconism / residency — Runtime Hotpatching

- [ ] **27.04** Bound patch allocation — CARRY-IN
- [ ] **27.05** Apply patch transactionally — CARRY-IN
- [ ] **27.06** Rollback after read failure — CARRY-IN

## Batch 245 — Primary (15 actions)

### Expanded IDE / tools — Agentic Runtime

- [ ] **18.04** Track per-agent conversation — CARRY-IN
- [ ] **18.05** Constrain tool recursion — CARRY-IN
- [ ] **18.06** Capture stdout/stderr separately — CARRY-IN

### Expanded IDE / tools — Agentic Runtime

- [ ] **18.07** Return exact process exit code — CARRY-IN
- [ ] **18.08** Apply tool-call timeout — CARRY-IN
- [ ] **18.09** Cancel spawned commands — CARRY-IN

### Beaconism / residency — Beaconism

- [ ] **03.01** Enforce generation-qualified admission/release — RECHECK
- [ ] **03.02** Reject stale/double lease release — RECHECK
- [ ] **03.03** Coalesce same-tensor concurrent acquisitions — RECHECK

### Original architecture / runtime — Universal Emulator

- [ ] **25.04** Implement CPU/device register abstraction — CARRY-IN
- [ ] **25.05** Decode valid instructions — CARRY-IN
- [ ] **25.06** Trap invalid instructions — CARRY-IN

### Production release / services — Colibri Provider

- [ ] **17.01** Discover local provider endpoint — CARRY-IN
- [ ] **17.02** Validate model listing schema — CARRY-IN
- [ ] **17.03** Select provider model — CARRY-IN

## Batch 246 — Primary (15 actions)

### Expanded IDE / tools — Debug Adapter

- [ ] **19.01** Launch debug adapter process — CARRY-IN
- [ ] **19.02** Attach when advertised — CARRY-IN
- [ ] **19.03** Set and clear breakpoints — CARRY-IN

### Deep2 / native compute — SSM/Mamba Kernels

- [ ] **08.01** Discover SSM architecture in model metadata — CARRY-IN
- [ ] **08.02** Map input projection tensor shapes — CARRY-IN
- [ ] **08.03** Implement depthwise causal conv1d — CARRY-IN

### REAP / REAPSELF — REAPSELF

- [ ] **01.07** Prove range-entropy decoder exactness — RECHECK
- [ ] **01.08** Verify GPU Fenwick decoder against CPU on every record — RECHECK
- [ ] **01.09** Reject corrupt record before output publication — RECHECK

### Beaconism / residency — Beaconism

- [ ] **03.04** Preserve pinned residency through eviction — RECHECK
- [ ] **03.05** Bound prefetch queue and cancellation — RECHECK
- [ ] **03.06** Drain shutdown futures before destruction — RECHECK

### Original architecture / runtime — Configuration & Crypto

- [ ] **29.04** Apply CLI precedence — CARRY-IN
- [ ] **29.05** Reject invalid GPU selection — CARRY-IN
- [ ] **29.06** Validate model paths — CARRY-IN

## Batch 247 — Primary (15 actions)

### Expanded IDE / tools — Debug Adapter

- [ ] **19.04** Verify conditional breakpoint handling — CARRY-IN
- [ ] **19.05** Step over — CARRY-IN
- [ ] **19.06** Step into — CARRY-IN

### REAP / REAPSELF — REAPSELF

- [ ] **01.10** Bound transient scratch workspace — RECHECK
- [ ] **01.11** Enforce host-only Beaconism admission in memoryless mode — RECHECK
- [ ] **01.12** Release generation-qualified reservations on every exit — RECHECK

### Deep2 / native compute — SSM/Mamba Kernels

- [ ] **08.04** Verify convolution padding boundaries — CARRY-IN
- [ ] **08.05** Verify recurrent scan state — CARRY-IN
- [ ] **08.06** Handle state reset on new request — CARRY-IN

### Production release / services — Colibri Provider

- [ ] **17.04** Forward generation request — CARRY-IN
- [ ] **17.05** Receive streaming SSE — CARRY-IN
- [ ] **17.06** Handle empty chunks — CARRY-IN

### Beaconism / residency — Beaconism

- [ ] **03.07** Verify reentrant observer callbacks — RECHECK
- [ ] **03.08** Account RAM alignment and mapped bytes — RECHECK
- [ ] **03.09** Account external GPU reservations — RECHECK

## Batch 248 — Primary (15 actions)

### Expanded IDE / tools — Debug Adapter

- [ ] **19.07** Step out — CARRY-IN
- [ ] **19.08** Pause and continue — CARRY-IN
- [ ] **19.09** Inspect stack frames — CARRY-IN

### Production release / services — CI, Stubs & Packaging

- [ ] **30.04** Compile independent C++17 tests — CARRY-IN
- [ ] **30.05** Register complete CTest suite — CARRY-IN
- [ ] **30.06** Retain JUnit and failure logs — CARRY-IN

### REAP / REAPSELF — REAPSELF

- [ ] **01.13** Verify package identity and L2 checksums — RECHECK
- [ ] **01.14** Connect device-resident reconstruction to consumers — RECHECK
- [ ] **01.15** Produce reproducible standalone REAPSELF certificate — RECHECK

### Deep2 / native compute — Native MoE Stability

- [ ] **09.01** Validate expert count and active-expert metadata — CARRY-IN
- [ ] **09.02** Compare router top-k indices — CARRY-IN
- [ ] **09.03** Verify expert weight quantization — CARRY-IN

### Original architecture / runtime — Original Architecture

- [ ] **04.01** Use actual immutable file-backed tensor bytes — RECHECK
- [ ] **04.02** Enforce transactional patch publication — RECHECK
- [ ] **04.03** Reconstruct base before patch reapply — RECHECK

## Batch 249 — Primary (15 actions)

### Expanded IDE / tools — Integrated Terminal

- [ ] **20.01** Create native child process — CARRY-IN
- [ ] **20.02** Apply requested cwd — CARRY-IN
- [ ] **20.03** Inject environment block — CARRY-IN

### Production release / services — Performance, Soak & Certification

- [ ] **31.01** Record model loading cold time — CARRY-IN
- [ ] **31.02** Record REAPSELF package loading time — CARRY-IN
- [ ] **31.03** Measure cold prefill TPS — CARRY-IN

### REAP / REAPSELF — GPU Entropy Decoder

- [ ] **10.01** Freeze CPU range-coder golden vectors — RECHECK
- [ ] **10.02** Validate Fenwick update arithmetic — RECHECK
- [ ] **10.03** Match Fenwick rescale threshold — RECHECK

### Deep2 / native compute — Native MoE Stability

- [ ] **09.04** Implement safe expert GEMV dispatch — CARRY-IN
- [ ] **09.05** Verify routing permutation — CARRY-IN
- [ ] **09.06** Implement bounded dispatch batching — CARRY-IN

### Beaconism / residency — Beaconism

- [ ] **03.10** Reject device-unsafe placement after quarantine — RECHECK
- [ ] **03.11** Recover only drained device generations — RECHECK
- [ ] **03.12** Track cross-GPU ownership and transfers — RECHECK

## Batch 250 — Primary (15 actions)

### Expanded IDE / tools — Integrated Terminal

- [ ] **20.04** Write stdin reliably — CARRY-IN
- [ ] **20.05** Capture stdout — CARRY-IN
- [ ] **20.06** Capture stderr — CARRY-IN

### Expanded IDE / tools — Integrated Terminal

- [ ] **20.07** Report exact exit code — CARRY-IN
- [ ] **20.08** Support Unicode output — CARRY-IN
- [ ] **20.09** Cancel active command — CARRY-IN

### Original architecture / runtime — Original Architecture

- [ ] **04.07** Exclude archived linker stubs — RECHECK
- [ ] **04.08** Validate model architecture metadata — RECHECK
- [ ] **04.09** Connect canonical REAP ROM loader — RECHECK

### Production release / services — Performance, Soak & Certification

- [ ] **31.04** Measure warm prefill TPS — CARRY-IN
- [ ] **31.05** Measure sustained decode TPS — CARRY-IN
- [ ] **31.06** Record RAM/VRAM peak — CARRY-IN

### REAP / REAPSELF — GPU Entropy Decoder

- [ ] **10.04** Verify initial range-code bytes — RECHECK
- [ ] **10.05** Verify cumulative model lookup — RECHECK
- [ ] **10.06** Verify bitstream termination — RECHECK

## Batch 251 — Kicker (15 actions)

### Expanded IDE / tools — Browser & WebView

- [ ] **21.01** Load HTTPS site — CARRY-IN
- [ ] **21.02** Handle certificate errors — CARRY-IN
- [ ] **21.03** Navigate forward/back — CARRY-IN

### Beaconism / residency — Beaconism

- [ ] **03.13** Prove no memoryless host-to-GPU spill — RECHECK
- [ ] **03.14** Stress concurrent session acquire/release — RECHECK
- [ ] **03.15** Certify live R9700/RX7800XT memory bounds — RECHECK

### Original architecture / runtime — Original Architecture

- [ ] **04.10** Connect native emulator execution — RECHECK
- [ ] **04.11** Verify MASM symbol ownership — RECHECK
- [ ] **04.12** Connect GPU tensor consumption — RECHECK

### Deep2 / native compute — CPU Reference Backend

- [ ] **12.01** Choose deterministic scalar baseline — CARRY-IN
- [ ] **12.02** Validate Q4_K unpacking — CARRY-IN
- [ ] **12.03** Validate Q6_K unpacking — CARRY-IN

### Production release / services — Production Release

- [ ] **06.01** Parse-check release verification scripts — RECHECK
- [ ] **06.02** Reject certification without source SHA — RECHECK
- [ ] **06.03** Verify receipt-to-source identity — RECHECK

## Batch 252 — Kicker (15 actions)

### Expanded IDE / tools — Browser & WebView

- [ ] **21.04** Expose DOM title — CARRY-IN
- [ ] **21.05** Expose DOM body — CARRY-IN
- [ ] **21.06** Implement limited JS bridge — CARRY-IN

### Deep2 / native compute — CPU Reference Backend

- [ ] **12.04** Validate MXFP4 decoding — CARRY-IN
- [ ] **12.05** Verify norm operations — CARRY-IN
- [ ] **12.06** Verify attention score and softmax — CARRY-IN

### Beaconism / residency — Dual GPU Placement

- [ ] **11.01** Record exact physical GPU identities — RECHECK
- [ ] **11.02** Assign layers by available VRAM — RECHECK
- [ ] **11.03** Enforce per-device residency limits — RECHECK

### Original architecture / runtime — Original Architecture

- [ ] **04.13** Verify CPU/GPU architecture parity — RECHECK
- [ ] **04.14** Test source-independent runtime reload — RECHECK
- [ ] **04.15** Produce original architecture runtime certificate — RECHECK

### REAP / REAPSELF — GPU Entropy Decoder

- [ ] **10.07** Validate GPU block offsets — RECHECK
- [ ] **10.08** Reject truncated block transfer — RECHECK
- [ ] **10.09** Handle GPU decoder cancellation — RECHECK

## Batch 253 — Kicker (15 actions)

### Expanded IDE / tools — Browser & WebView

- [ ] **21.07** Prevent cross-origin leakage — CARRY-IN
- [ ] **21.08** Cancel navigation — CARRY-IN
- [ ] **21.09** Handle offline mode — CARRY-IN

### REAP / REAPSELF — GPU Entropy Decoder

- [ ] **10.10** Compare all entropy blocks to CPU — RECHECK
- [ ] **10.11** Investigate historical 563/566 failures — RECHECK
- [ ] **10.12** Prohibit silent CPU fallback in certified path — RECHECK

### Deep2 / native compute — Architecture Support Matrix

- [ ] **15.01** Identify supported dense GPT model — CARRY-IN
- [ ] **15.02** Identify Llama/Qwen attention — CARRY-IN
- [ ] **15.03** Identify Nemotron hybrid blocks — CARRY-IN

### Beaconism / residency — Dual GPU Placement

- [ ] **11.07** Track command-buffer ownership — RECHECK
- [ ] **11.08** Test draft/target split — RECHECK
- [ ] **11.09** Test device-specific quarantine — RECHECK

### Original architecture / runtime — Tokenizer & Streaming

- [ ] **14.01** Parse tokenizer metadata safely — RECHECK
- [ ] **14.02** Validate vocabulary size — RECHECK
- [ ] **14.03** Preserve architecture special tokens — RECHECK

## Batch 254 — Kicker (15 actions)

### Expanded IDE / tools — ScreenPilot Vision

- [ ] **22.01** Capture fresh screen frame — CARRY-IN
- [ ] **22.02** Authenticate capture session — CARRY-IN
- [ ] **22.03** Enforce user action permissions — CARRY-IN

### Production release / services — Production Release

- [ ] **06.07** Build Win32 native Release cleanly — RECHECK
- [ ] **06.08** Build Linux reference closure targets — RECHECK
- [ ] **06.09** Detect unresolved symbols and no-op stubs — RECHECK

### REAP / REAPSELF — GPU Entropy Decoder

- [ ] **10.13** Reduce decoded host staging — RECHECK
- [ ] **10.14** Verify GPU lease handoff — RECHECK
- [ ] **10.15** Publish full-parity entropy receipt — RECHECK

### Deep2 / native compute — Architecture Support Matrix

- [ ] **15.04** Identify GPT-OSS MoE — CARRY-IN
- [ ] **15.05** Identify SSM/Mamba topology — CARRY-IN
- [ ] **15.06** Validate tensor-name mapping — CARRY-IN

### Beaconism / residency — Dual GPU Placement

- [ ] **11.10** Rebalance after device loss — RECHECK
- [ ] **11.11** Verify single-GPU fallback quality — RECHECK
- [ ] **11.12** Run concurrent agent decode — RECHECK

## Batch 255 — Kicker (15 actions)

### Expanded IDE / tools — ScreenPilot Vision

- [ ] **22.04** Reject stale screenshot — CARRY-IN
- [ ] **22.05** Preserve monitor geometry — CARRY-IN
- [ ] **22.06** Calibrate DPI scaling — CARRY-IN

### Expanded IDE / tools — ScreenPilot Vision

- [ ] **22.07** Support multi-monitor coordinates — CARRY-IN
- [ ] **22.08** Connect actual vision model — CARRY-IN
- [ ] **22.09** Generate structured observation — CARRY-IN

### Production release / services — Production Release

- [ ] **06.10** Build independently reproducible package — RECHECK
- [ ] **06.11** Inventory shipping binary dependencies — RECHECK
- [ ] **06.12** Capture dual-GPU hardware receipts — RECHECK

### Original architecture / runtime — Tokenizer & Streaming

- [ ] **14.07** Reject invalid continuation bytes — RECHECK
- [ ] **14.08** Handle cancellation mid-codepoint — RECHECK
- [ ] **14.09** Apply EOS and stop sequences — RECHECK

### REAP / REAPSELF — REAP Model ROM

- [ ] **24.01** Version ROM format — RECHECK
- [ ] **24.02** Bind source model SHA — RECHECK
- [ ] **24.03** Enumerate stored tensors — RECHECK

## Batch 256 — Kicker (15 actions)

### Expanded IDE / tools — Sunshine Integration

- [ ] **23.01** Locate canonical Sunshine implementation — CARRY-IN
- [ ] **23.02** Identify build target — CARRY-IN
- [ ] **23.03** Link native IDE command — CARRY-IN

### Original architecture / runtime — Tokenizer & Streaming

- [ ] **14.10** Prevent duplicate streamed bytes — RECHECK
- [ ] **14.11** Verify server/client stream agreement — RECHECK
- [ ] **14.12** Compare reference token IDs — RECHECK

### Production release / services — Production Release

- [ ] **06.13** Perform clean-machine installer smoke — RECHECK
- [ ] **06.14** Freeze signed release manifest and hashes — RECHECK
- [ ] **06.15** Publish only after all mandatory gates PASS — RECHECK

### Deep2 / native compute — Architecture Support Matrix

- [ ] **15.07** Validate head count and GQA factors — CARRY-IN
- [ ] **15.08** Validate layer index bounds — CARRY-IN
- [ ] **15.09** Validate FFN dimensions — CARRY-IN

### Beaconism / residency — Dual GPU Placement

- [ ] **11.13** Measure dual-GPU throughput — RECHECK
- [ ] **11.14** Measure transfer overhead — RECHECK
- [ ] **11.15** Issue dual-GPU acceptance receipt — RECHECK

## Batch 257 — Kicker (15 actions)

### Expanded IDE / tools — Sunshine Integration

- [ ] **23.04** Expose configuration surface — CARRY-IN
- [ ] **23.05** Start and stop engine safely — CARRY-IN
- [ ] **23.06** Validate capture/display pipeline — CARRY-IN

### Beaconism / residency — KV Cache & Sessions

- [ ] **13.01** Reset KV metadata on new request — RECHECK
- [ ] **13.02** Reject overflow at max position — RECHECK
- [ ] **13.03** Isolate concurrent session KV — RECHECK

### Original architecture / runtime — Tokenizer & Streaming

- [ ] **14.13** Test troublesome model templates — RECHECK
- [ ] **14.14** Run long Unicode generation — RECHECK
- [ ] **14.15** Publish tokenizer acceptance — RECHECK

### Production release / services — Local API Server

- [ ] **16.07** Enforce concurrent request admission — RECHECK
- [ ] **16.08** Reject oversized payloads — RECHECK
- [ ] **16.09** Bound worker threads — RECHECK

### REAP / REAPSELF — REAP Model ROM

- [ ] **24.07** Reject corrupt ROM input — RECHECK
- [ ] **24.08** Support stream-only ROM loader — RECHECK
- [ ] **24.09** Map ROM architecture — RECHECK

## Batch 258 — Kicker (15 actions)

### Expanded IDE / tools — Sunshine Integration

- [ ] **23.07** Validate input routing — CARRY-IN
- [ ] **23.08** Constrain network exposure — CARRY-IN
- [ ] **23.09** Authenticate sessions — CARRY-IN

### Deep2 / native compute — Deep2

- [ ] **02.07** Complete SSM causal convolution — RECHECK
- [ ] **02.08** Complete SSM recurrent update — RECHECK
- [ ] **02.09** Complete gated attention parity — RECHECK

### Beaconism / residency — KV Cache & Sessions

- [ ] **13.07** Test cache layout across GQA heads — RECHECK
- [ ] **13.08** Handle cancellation cleanup — RECHECK
- [ ] **13.09** Handle unload/reload cleanup — RECHECK

### Original architecture / runtime — Universal Emulator

- [ ] **25.01** Define supported emulated targets — RECHECK
- [ ] **25.02** Load canonical emulator implementation — RECHECK
- [ ] **25.03** Implement memory address model — RECHECK

### Production release / services — Local API Server

- [ ] **16.10** Provide model load/unload feedback — RECHECK
- [ ] **16.11** Enforce authentication on exposed ports — RECHECK
- [ ] **16.12** Validate tool-call responses — RECHECK

## Batch 259 — Kicker (15 actions)

### Expanded IDE / tools — TTS Engine

- [ ] **28.01** Initialize native TTS backend — CARRY-IN
- [ ] **28.02** Enumerate installed voices — CARRY-IN
- [ ] **28.03** Select requested voice — CARRY-IN

### REAP / REAPSELF — REAP Model ROM

- [ ] **24.10** Connect REAPSELF records — RECHECK
- [ ] **24.11** Connect Deep2 runtime — RECHECK
- [ ] **24.12** Support format migration — RECHECK

### Deep2 / native compute — Deep2

- [ ] **02.10** Enable safe native Vulkan MoE routing — RECHECK
- [ ] **02.11** Prove persistent KV read/write ownership — RECHECK
- [ ] **02.12** Verify multistep prefill-to-decode parity — RECHECK

### Beaconism / residency — KV Cache & Sessions

- [ ] **13.10** Verify truncated-context policy — RECHECK
- [ ] **13.11** Verify dual-GPU KV owner — RECHECK
- [ ] **13.12** Test 100K-token metadata bounds — RECHECK

### Original architecture / runtime — Universal Emulator

- [ ] **25.07** Validate resource bounds — RECHECK
- [ ] **25.08** Test deterministic execution — RECHECK
- [ ] **25.09** Expose step/run/pause API — RECHECK

## Batch 260 — Kicker (15 actions)

### Expanded IDE / tools — TTS Engine

- [ ] **28.04** Normalize UTF-8 input — CARRY-IN
- [ ] **28.05** Handle punctuation and pauses — CARRY-IN
- [ ] **28.06** Stream synthesized samples — CARRY-IN

### Expanded IDE / tools — TTS Engine

- [ ] **28.07** Cancel synthesis — CARRY-IN
- [ ] **28.08** Reject empty text — CARRY-IN
- [ ] **28.09** Handle lost output device — CARRY-IN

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
