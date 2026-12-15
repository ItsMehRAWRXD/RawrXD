# RawrXD — 31-batch / 465-target closure ledger

Source: December 7, 2026 subsystem audit and current GitHub closure branch.

**Scope:** six immediate 15-target batches (90 targets), followed by 25 additional 15-target batches (375 targets): **465 distinct targets**. This file is an execution backlog, **not a PASS receipt**. The same feature must be implemented, integrated, tested, runtime-verified, and certified before its completion box may be marked.

**Publication rules:** branch `codex/reap-production-closure`; never force-push; re-fetch SHA for each write; no replacement of newer code; no invented CI, parity, GUI or hardware receipts; `PROMOTE=0` until all mandatory release gates pass.

**Priority order:** Deep2 numerical parity → missing Vulkan kernels → REAPSELF GPU entropy → Beaconism lifetime → IDE/launcher E2E → stub elimination → release certification.

**Status convention:** all items below are unchecked acceptance targets. Individual source commits can contribute, but do not close an item without passing evidence. For tracking, annotate each item with `commit:`, `test:`, `receipt:` after verification.

## Batch 01 / 31 — REAPSELF (primary/kicker ledger)

- [ ] **01.01** Prove package-only reconstruction with original GGUF absent
- [ ] **01.02** Confirm RAW and ZERO codec byte parity
- [ ] **01.03** Confirm CONSTANT and REPEAT codec byte parity
- [ ] **01.04** Confirm DICTIONARY reference bounds
- [ ] **01.05** Confirm BITPACK and DELTA parity
- [ ] **01.06** Confirm RLE and LZ parity
- [ ] **01.07** Prove range-entropy decoder exactness
- [ ] **01.08** Verify GPU Fenwick decoder against CPU on every record
- [ ] **01.09** Reject corrupt record before output publication
- [ ] **01.10** Bound transient scratch workspace
- [ ] **01.11** Enforce host-only Beaconism admission in memoryless mode
- [ ] **01.12** Release generation-qualified reservations on every exit
- [ ] **01.13** Verify package identity and L2 checksums
- [ ] **01.14** Connect device-resident reconstruction to consumers
- [ ] **01.15** Produce reproducible standalone REAPSELF certificate

## Batch 02 / 31 — Deep2 (primary/kicker ledger)

- [ ] **02.01** Capture CPU reference prefill logits
- [ ] **02.02** Capture native prefill logits
- [ ] **02.03** Report first-divergent token/op
- [ ] **02.04** Verify Q4_K lm_head GEMV parity
- [ ] **02.05** Verify Q6_K dequant/GEMV parity
- [ ] **02.06** Verify MXFP4 router/expert parity
- [ ] **02.07** Complete SSM causal convolution
- [ ] **02.08** Complete SSM recurrent update
- [ ] **02.09** Complete gated attention parity
- [ ] **02.10** Enable safe native Vulkan MoE routing
- [ ] **02.11** Prove persistent KV read/write ownership
- [ ] **02.12** Verify multistep prefill-to-decode parity
- [ ] **02.13** Sustain dual-GPU decoding without fallback
- [ ] **02.14** Measure decode TPS and memory at fixed SHA
- [ ] **02.15** Issue R19/R20 native runtime acceptance receipts

## Batch 03 / 31 — Beaconism (primary/kicker ledger)

- [ ] **03.01** Enforce generation-qualified admission/release
- [ ] **03.02** Reject stale/double lease release
- [ ] **03.03** Coalesce same-tensor concurrent acquisitions
- [ ] **03.04** Preserve pinned residency through eviction
- [ ] **03.05** Bound prefetch queue and cancellation
- [ ] **03.06** Drain shutdown futures before destruction
- [ ] **03.07** Verify reentrant observer callbacks
- [ ] **03.08** Account RAM alignment and mapped bytes
- [ ] **03.09** Account external GPU reservations
- [ ] **03.10** Reject device-unsafe placement after quarantine
- [ ] **03.11** Recover only drained device generations
- [ ] **03.12** Track cross-GPU ownership and transfers
- [ ] **03.13** Prove no memoryless host-to-GPU spill
- [ ] **03.14** Stress concurrent session acquire/release
- [ ] **03.15** Certify live R9700/RX7800XT memory bounds

## Batch 04 / 31 — Original Architecture (primary/kicker ledger)

- [ ] **04.01** Use actual immutable file-backed tensor bytes
- [ ] **04.02** Enforce transactional patch publication
- [ ] **04.03** Reconstruct base before patch reapply
- [ ] **04.04** Check patch toggle and removal rollback
- [ ] **04.05** Bound base-plus-patch-plus-staging memory
- [ ] **04.06** Resolve real native backend entrypoints
- [ ] **04.07** Exclude archived linker stubs
- [ ] **04.08** Validate model architecture metadata
- [ ] **04.09** Connect canonical REAP ROM loader
- [ ] **04.10** Connect native emulator execution
- [ ] **04.11** Verify MASM symbol ownership
- [ ] **04.12** Connect GPU tensor consumption
- [ ] **04.13** Verify CPU/GPU architecture parity
- [ ] **04.14** Test source-independent runtime reload
- [ ] **04.15** Produce original architecture runtime certificate

## Batch 05 / 31 — Expanded IDE (primary/kicker ledger)

- [ ] **05.01** Preserve dirty-state across failed save
- [ ] **05.02** Restore active tab selection on load failure
- [ ] **05.03** Validate all tab identity boundaries
- [ ] **05.04** Recover UTF-8 and unsaved document sessions
- [ ] **05.05** Test canonical GUI launcher from clean checkout
- [ ] **05.06** Run Win32 terminal lifecycle smoke
- [ ] **05.07** Run DAP launch/step/stop smoke
- [ ] **05.08** Verify browser HTTPS and DOM
- [ ] **05.09** Verify workspace indexing and file search
- [ ] **05.10** Verify model selector and backend discovery
- [ ] **05.11** Verify agent tool permissions and cancellation
- [ ] **05.12** Connect Sunshine lifecycle to IDE
- [ ] **05.13** Connect ScreenPilot vision inference
- [ ] **05.14** Run repeated IDE cold-start and shutdown
- [ ] **05.15** Certify editor+AI+agent E2E workflow

## Batch 06 / 31 — Production Release (primary/kicker ledger)

- [ ] **06.01** Parse-check release verification scripts
- [ ] **06.02** Reject certification without source SHA
- [ ] **06.03** Verify receipt-to-source identity
- [ ] **06.04** Check artifact length, checksum and mutation
- [ ] **06.05** Preserve failed-job logs
- [ ] **06.06** Generate CTest JUnit artifacts
- [ ] **06.07** Build Win32 native Release cleanly
- [ ] **06.08** Build Linux reference closure targets
- [ ] **06.09** Detect unresolved symbols and no-op stubs
- [ ] **06.10** Build independently reproducible package
- [ ] **06.11** Inventory shipping binary dependencies
- [ ] **06.12** Capture dual-GPU hardware receipts
- [ ] **06.13** Perform clean-machine installer smoke
- [ ] **06.14** Freeze signed release manifest and hashes
- [ ] **06.15** Publish only after all mandatory gates PASS

## Batch 07 / 31 — Vulkan Q4/Q6 GEMV (25-wave expansion)

- [ ] **07.01** Enumerate R9700 and RX7800XT physical adapters
- [ ] **07.02** Verify PCI and vendor identity
- [ ] **07.03** Validate Q4_K packed block geometry
- [ ] **07.04** Verify Q4_K block-wise dot products
- [ ] **07.05** Validate Q6_K scales and zero points
- [ ] **07.06** Compare Vulkan GEMV output to scalar CPU
- [ ] **07.07** Bound shader dispatch dimensions
- [ ] **07.08** Reject zero-size dispatch
- [ ] **07.09** Test 5632-to-32000 lm_head geometry
- [ ] **07.10** Isolate first divergent reduction op
- [ ] **07.11** Validate accumulator precision
- [ ] **07.12** Test descriptor lifetime across dispatch
- [ ] **07.13** Test async fence completion
- [ ] **07.14** Benchmark warm/cold GPU decode
- [ ] **07.15** Publish Q4/Q6 GPU parity receipt

## Batch 08 / 31 — SSM/Mamba Kernels (25-wave expansion)

- [ ] **08.01** Discover SSM architecture in model metadata
- [ ] **08.02** Map input projection tensor shapes
- [ ] **08.03** Implement depthwise causal conv1d
- [ ] **08.04** Verify convolution padding boundaries
- [ ] **08.05** Verify recurrent scan state
- [ ] **08.06** Handle state reset on new request
- [ ] **08.07** Reject state dimension overflow
- [ ] **08.08** Support chunked prefill
- [ ] **08.09** Support token-by-token decode
- [ ] **08.10** Synchronize SSM buffers with KV path
- [ ] **08.11** Compare CPU and GPU SSM outputs
- [ ] **08.12** Test two concurrent SSM sessions
- [ ] **08.13** Test cancellation mid-scan
- [ ] **08.14** Measure SSM throughput
- [ ] **08.15** Publish SSM GPU certificate

## Batch 09 / 31 — Native MoE Stability (25-wave expansion)

- [ ] **09.01** Validate expert count and active-expert metadata
- [ ] **09.02** Compare router top-k indices
- [ ] **09.03** Verify expert weight quantization
- [ ] **09.04** Implement safe expert GEMV dispatch
- [ ] **09.05** Verify routing permutation
- [ ] **09.06** Implement bounded dispatch batching
- [ ] **09.07** Synchronize expert output reduction
- [ ] **09.08** Recover from injected device loss
- [ ] **09.09** Quarantine only failing GPU
- [ ] **09.10** Free stale command buffers
- [ ] **09.11** Recompute state after fallback
- [ ] **09.12** Test 24/128 expert reduction semantics
- [ ] **09.13** Compare original/reduced coherent generation
- [ ] **09.14** Run 1K-token MoE endurance
- [ ] **09.15** Publish device-loss-free MoE receipt

## Batch 10 / 31 — GPU Entropy Decoder (25-wave expansion)

- [ ] **10.01** Freeze CPU range-coder golden vectors
- [ ] **10.02** Validate Fenwick update arithmetic
- [ ] **10.03** Match Fenwick rescale threshold
- [ ] **10.04** Verify initial range-code bytes
- [ ] **10.05** Verify cumulative model lookup
- [ ] **10.06** Verify bitstream termination
- [ ] **10.07** Validate GPU block offsets
- [ ] **10.08** Reject truncated block transfer
- [ ] **10.09** Handle GPU decoder cancellation
- [ ] **10.10** Compare all entropy blocks to CPU
- [ ] **10.11** Investigate historical 563/566 failures
- [ ] **10.12** Prohibit silent CPU fallback in certified path
- [ ] **10.13** Reduce decoded host staging
- [ ] **10.14** Verify GPU lease handoff
- [ ] **10.15** Publish full-parity entropy receipt

## Batch 11 / 31 — Dual GPU Placement (25-wave expansion)

- [ ] **11.01** Record exact physical GPU identities
- [ ] **11.02** Assign layers by available VRAM
- [ ] **11.03** Enforce per-device residency limits
- [ ] **11.04** Avoid duplicate tensor uploads
- [ ] **11.05** Bind KV buffers to owning device
- [ ] **11.06** Synchronize cross-device transfers
- [ ] **11.07** Track command-buffer ownership
- [ ] **11.08** Test draft/target split
- [ ] **11.09** Test device-specific quarantine
- [ ] **11.10** Rebalance after device loss
- [ ] **11.11** Verify single-GPU fallback quality
- [ ] **11.12** Run concurrent agent decode
- [ ] **11.13** Measure dual-GPU throughput
- [ ] **11.14** Measure transfer overhead
- [ ] **11.15** Issue dual-GPU acceptance receipt

## Batch 12 / 31 — CPU Reference Backend (25-wave expansion)

- [ ] **12.01** Choose deterministic scalar baseline
- [ ] **12.02** Validate Q4_K unpacking
- [ ] **12.03** Validate Q6_K unpacking
- [ ] **12.04** Validate MXFP4 decoding
- [ ] **12.05** Verify norm operations
- [ ] **12.06** Verify attention score and softmax
- [ ] **12.07** Verify RoPE positions
- [ ] **12.08** Verify MoE router and expert GEMV
- [ ] **12.09** Verify SSM state updates
- [ ] **12.10** Verify entropy decode reference
- [ ] **12.11** Verify tokenizer encode/decode
- [ ] **12.12** Measure thread scaling
- [ ] **12.13** Detect nonfinite logits
- [ ] **12.14** Check CPU fallback ownership
- [ ] **12.15** Publish scalar reference hash

## Batch 13 / 31 — KV Cache & Sessions (25-wave expansion)

- [ ] **13.01** Reset KV metadata on new request
- [ ] **13.02** Reject overflow at max position
- [ ] **13.03** Isolate concurrent session KV
- [ ] **13.04** Validate prefill-to-decode handoff
- [ ] **13.05** Test per-token KV append
- [ ] **13.06** Test attention over cached keys
- [ ] **13.07** Test cache layout across GQA heads
- [ ] **13.08** Handle cancellation cleanup
- [ ] **13.09** Handle unload/reload cleanup
- [ ] **13.10** Verify truncated-context policy
- [ ] **13.11** Verify dual-GPU KV owner
- [ ] **13.12** Test 100K-token metadata bounds
- [ ] **13.13** Compare GPU/CPU cache parity
- [ ] **13.14** Stress 1000 session reuses
- [ ] **13.15** Publish KV lifecycle receipt

## Batch 14 / 31 — Tokenizer & Streaming (25-wave expansion)

- [ ] **14.01** Parse tokenizer metadata safely
- [ ] **14.02** Validate vocabulary size
- [ ] **14.03** Preserve architecture special tokens
- [ ] **14.04** Handle Harmony and plain templates
- [ ] **14.05** Verify token-to-byte decode
- [ ] **14.06** Handle split UTF-8 sequences
- [ ] **14.07** Reject invalid continuation bytes
- [ ] **14.08** Handle cancellation mid-codepoint
- [ ] **14.09** Apply EOS and stop sequences
- [ ] **14.10** Prevent duplicate streamed bytes
- [ ] **14.11** Verify server/client stream agreement
- [ ] **14.12** Compare reference token IDs
- [ ] **14.13** Test troublesome model templates
- [ ] **14.14** Run long Unicode generation
- [ ] **14.15** Publish tokenizer acceptance

## Batch 15 / 31 — Architecture Support Matrix (25-wave expansion)

- [ ] **15.01** Identify supported dense GPT model
- [ ] **15.02** Identify Llama/Qwen attention
- [ ] **15.03** Identify Nemotron hybrid blocks
- [ ] **15.04** Identify GPT-OSS MoE
- [ ] **15.05** Identify SSM/Mamba topology
- [ ] **15.06** Validate tensor-name mapping
- [ ] **15.07** Validate head count and GQA factors
- [ ] **15.08** Validate layer index bounds
- [ ] **15.09** Validate FFN dimensions
- [ ] **15.10** Reject unsupported metadata explicitly
- [ ] **15.11** Load known reference prompts
- [ ] **15.12** Compare CPU logits
- [ ] **15.13** Compare Vulkan logits
- [ ] **15.14** Record per-family limitations
- [ ] **15.15** Publish architecture support matrix

## Batch 16 / 31 — Local API Server (25-wave expansion)

- [ ] **16.01** Bind loopback server lifecycle
- [ ] **16.02** Implement model listing
- [ ] **16.03** Validate completion request JSON
- [ ] **16.04** Validate chat template selection
- [ ] **16.05** Stream valid SSE events
- [ ] **16.06** Handle cancellation/disconnect
- [ ] **16.07** Enforce concurrent request admission
- [ ] **16.08** Reject oversized payloads
- [ ] **16.09** Bound worker threads
- [ ] **16.10** Provide model load/unload feedback
- [ ] **16.11** Enforce authentication on exposed ports
- [ ] **16.12** Validate tool-call responses
- [ ] **16.13** Handle request timeouts
- [ ] **16.14** Run sustained 100-client test
- [ ] **16.15** Publish server compatibility receipt

## Batch 17 / 31 — Colibri Provider (25-wave expansion)

- [ ] **17.01** Discover local provider endpoint
- [ ] **17.02** Validate model listing schema
- [ ] **17.03** Select provider model
- [ ] **17.04** Forward generation request
- [ ] **17.05** Receive streaming SSE
- [ ] **17.06** Handle empty chunks
- [ ] **17.07** Handle malformed JSON chunks
- [ ] **17.08** Cancel in-flight request
- [ ] **17.09** Reconnect after transport loss
- [ ] **17.10** Enforce timeout
- [ ] **17.11** Prevent duplicate emitted tokens
- [ ] **17.12** Expose provider health to UI
- [ ] **17.13** Integrate agent execution
- [ ] **17.14** Record provider fallback reason
- [ ] **17.15** Publish Colibri E2E receipt

## Batch 18 / 31 — Agentic Runtime (25-wave expansion)

- [ ] **18.01** Validate tool schema
- [ ] **18.02** Check tool permission policy
- [ ] **18.03** Bind authorized model endpoint
- [ ] **18.04** Track per-agent conversation
- [ ] **18.05** Constrain tool recursion
- [ ] **18.06** Capture stdout/stderr separately
- [ ] **18.07** Return exact process exit code
- [ ] **18.08** Apply tool-call timeout
- [ ] **18.09** Cancel spawned commands
- [ ] **18.10** Prevent stale result reuse
- [ ] **18.11** Support workspace file operations
- [ ] **18.12** Support browser and debugger tools
- [ ] **18.13** Test repeated tool-failure recovery
- [ ] **18.14** Benchmark cold and warm runs
- [ ] **18.15** Publish agent reliability receipt

## Batch 19 / 31 — Debug Adapter (DAP) (25-wave expansion)

- [ ] **19.01** Launch debug adapter process
- [ ] **19.02** Attach when advertised
- [ ] **19.03** Set and clear breakpoints
- [ ] **19.04** Verify conditional breakpoint handling
- [ ] **19.05** Step over
- [ ] **19.06** Step into
- [ ] **19.07** Step out
- [ ] **19.08** Pause and continue
- [ ] **19.09** Inspect stack frames
- [ ] **19.10** Inspect variables and threads
- [ ] **19.11** Capture debugger stdout/stderr
- [ ] **19.12** Propagate target exit status
- [ ] **19.13** Restart debug session
- [ ] **19.14** Clean stale debug resources
- [ ] **19.15** Publish DAP integration receipt

## Batch 20 / 31 — Integrated Terminal (25-wave expansion)

- [ ] **20.01** Create native child process
- [ ] **20.02** Apply requested cwd
- [ ] **20.03** Inject environment block
- [ ] **20.04** Write stdin reliably
- [ ] **20.05** Capture stdout
- [ ] **20.06** Capture stderr
- [ ] **20.07** Report exact exit code
- [ ] **20.08** Support Unicode output
- [ ] **20.09** Cancel active command
- [ ] **20.10** Terminate orphan child
- [ ] **20.11** Resize terminal viewport
- [ ] **20.12** Select shell profile
- [ ] **20.13** Reopen terminal session
- [ ] **20.14** Stress repeated command execution
- [ ] **20.15** Publish terminal acceptance

## Batch 21 / 31 — Browser & WebView (25-wave expansion)

- [ ] **21.01** Load HTTPS site
- [ ] **21.02** Handle certificate errors
- [ ] **21.03** Navigate forward/back
- [ ] **21.04** Expose DOM title
- [ ] **21.05** Expose DOM body
- [ ] **21.06** Implement limited JS bridge
- [ ] **21.07** Prevent cross-origin leakage
- [ ] **21.08** Cancel navigation
- [ ] **21.09** Handle offline mode
- [ ] **21.10** Dispose navigation callbacks
- [ ] **21.11** Isolate browser sessions
- [ ] **21.12** Invoke browser agent tool
- [ ] **21.13** Observe WebView dependency packaging
- [ ] **21.14** Test repeated open/close
- [ ] **21.15** Publish browser acceptance

## Batch 22 / 31 — ScreenPilot Vision (25-wave expansion)

- [ ] **22.01** Capture fresh screen frame
- [ ] **22.02** Authenticate capture session
- [ ] **22.03** Enforce user action permissions
- [ ] **22.04** Reject stale screenshot
- [ ] **22.05** Preserve monitor geometry
- [ ] **22.06** Calibrate DPI scaling
- [ ] **22.07** Support multi-monitor coordinates
- [ ] **22.08** Connect actual vision model
- [ ] **22.09** Generate structured observation
- [ ] **22.10** Plan bounded actions
- [ ] **22.11** Validate mouse coordinates
- [ ] **22.12** Validate keyboard action policy
- [ ] **22.13** Cancel in-progress action
- [ ] **22.14** Stress see-reason-act loop
- [ ] **22.15** Publish visual inference E2E receipt

## Batch 23 / 31 — Sunshine Integration (25-wave expansion)

- [ ] **23.01** Locate canonical Sunshine implementation
- [ ] **23.02** Identify build target
- [ ] **23.03** Link native IDE command
- [ ] **23.04** Expose configuration surface
- [ ] **23.05** Start and stop engine safely
- [ ] **23.06** Validate capture/display pipeline
- [ ] **23.07** Validate input routing
- [ ] **23.08** Constrain network exposure
- [ ] **23.09** Authenticate sessions
- [ ] **23.10** Handle reconnect
- [ ] **23.11** Handle display resolution change
- [ ] **23.12** Handle encoder failure
- [ ] **23.13** Test Windows runtime lifecycle
- [ ] **23.14** Package required components
- [ ] **23.15** Publish Sunshine acceptance

## Batch 24 / 31 — REAP Model ROM (25-wave expansion)

- [ ] **24.01** Version ROM format
- [ ] **24.02** Bind source model SHA
- [ ] **24.03** Enumerate stored tensors
- [ ] **24.04** Preserve reconstruction metadata
- [ ] **24.05** Validate physical offsets
- [ ] **24.06** Verify ROM manifest checksum
- [ ] **24.07** Reject corrupt ROM input
- [ ] **24.08** Support stream-only ROM loader
- [ ] **24.09** Map ROM architecture
- [ ] **24.10** Connect REAPSELF records
- [ ] **24.11** Connect Deep2 runtime
- [ ] **24.12** Support format migration
- [ ] **24.13** Prove exact reconstruction where promised
- [ ] **24.14** Test memory-bounded ROM decode
- [ ] **24.15** Publish ROM certification

## Batch 25 / 31 — Universal Emulator (25-wave expansion)

- [ ] **25.01** Define supported emulated targets
- [ ] **25.02** Load canonical emulator implementation
- [ ] **25.03** Implement memory address model
- [ ] **25.04** Implement CPU/device register abstraction
- [ ] **25.05** Decode valid instructions
- [ ] **25.06** Trap invalid instructions
- [ ] **25.07** Validate resource bounds
- [ ] **25.08** Test deterministic execution
- [ ] **25.09** Expose step/run/pause API
- [ ] **25.10** Connect DAP debugger
- [ ] **25.11** Connect IDE view
- [ ] **25.12** Integrate ROM model loader
- [ ] **25.13** Handle unsupported target explicitly
- [ ] **25.14** Test real representative workload
- [ ] **25.15** Publish emulator certificate

## Batch 26 / 31 — Canonical Model Loader (25-wave expansion)

- [ ] **26.01** Select GGUF path
- [ ] **26.02** Enumerate GGUF shards
- [ ] **26.03** Select REAP package
- [ ] **26.04** Select REAPSELF package
- [ ] **26.05** Select ROM image
- [ ] **26.06** Validate container metadata
- [ ] **26.07** Validate tokenizer compatibility
- [ ] **26.08** Determine architecture
- [ ] **26.09** Choose CPU/Vulkan backend
- [ ] **26.10** Request residency admission
- [ ] **26.11** Report progress
- [ ] **26.12** Support cancellation
- [ ] **26.13** Handle clean unload
- [ ] **26.14** Recover from bad package
- [ ] **26.15** Publish loader support matrix

## Batch 27 / 31 — Runtime Hotpatching (25-wave expansion)

- [ ] **27.01** Resolve original tensor by model SHA
- [ ] **27.02** Validate patch type
- [ ] **27.03** Validate patch range
- [ ] **27.04** Bound patch allocation
- [ ] **27.05** Apply patch transactionally
- [ ] **27.06** Rollback after read failure
- [ ] **27.07** Reconstruct immutable base
- [ ] **27.08** Avoid patch ordering drift
- [ ] **27.09** Invalidate CPU cache
- [ ] **27.10** Invalidate GPU residency
- [ ] **27.11** Coordinate active requests
- [ ] **27.12** Reject stale model identity
- [ ] **27.13** Exercise concurrent patch attempts
- [ ] **27.14** Remove archived no-op patch symbols
- [ ] **27.15** Publish patch correctness receipt

## Batch 28 / 31 — TTS Engine (25-wave expansion)

- [ ] **28.01** Initialize native TTS backend
- [ ] **28.02** Enumerate installed voices
- [ ] **28.03** Select requested voice
- [ ] **28.04** Normalize UTF-8 input
- [ ] **28.05** Handle punctuation and pauses
- [ ] **28.06** Stream synthesized samples
- [ ] **28.07** Cancel synthesis
- [ ] **28.08** Reject empty text
- [ ] **28.09** Handle lost output device
- [ ] **28.10** Recover after TTS failure
- [ ] **28.11** Release audio buffers
- [ ] **28.12** Expose IDE UI control
- [ ] **28.13** Expose agent tool safely
- [ ] **28.14** Test 100 repeated syntheses
- [ ] **28.15** Publish TTS acceptance

## Batch 29 / 31 — Configuration & Crypto (25-wave expansion)

- [ ] **29.01** Define config schema/version
- [ ] **29.02** Load persisted settings
- [ ] **29.03** Apply environment overrides
- [ ] **29.04** Apply CLI precedence
- [ ] **29.05** Reject invalid GPU selection
- [ ] **29.06** Validate model paths
- [ ] **29.07** Validate server endpoints
- [ ] **29.08** Migrate old configuration
- [ ] **29.09** Inventory Carmilla cipher algorithm
- [ ] **29.10** Verify nonce uniqueness
- [ ] **29.11** Verify key lifecycle
- [ ] **29.12** Reject tampered encrypted package
- [ ] **29.13** Detect embedded secrets
- [ ] **29.14** Validate dependency provenance
- [ ] **29.15** Publish config and security receipts

## Batch 30 / 31 — CI, Stubs & Packaging (25-wave expansion)

- [ ] **30.01** Record branch head SHA
- [ ] **30.02** Deduplicate redundant CI triggers
- [ ] **30.03** Compile clean Win32 Release
- [ ] **30.04** Compile independent C++17 tests
- [ ] **30.05** Register complete CTest suite
- [ ] **30.06** Retain JUnit and failure logs
- [ ] **30.07** Enumerate linked native symbols
- [ ] **30.08** Identify reachable no-op stubs
- [ ] **30.09** Replace production placeholders
- [ ] **30.10** Exclude archived reference objects
- [ ] **30.11** Inventory runtime dependencies
- [ ] **30.12** Build portable artifact
- [ ] **30.13** Generate artifact SHA-256 manifest
- [ ] **30.14** Perform clean checkout smoke
- [ ] **30.15** Block promotion on missing evidence

## Batch 31 / 31 — Performance, Soak & Certification (25-wave expansion)

- [ ] **31.01** Record model loading cold time
- [ ] **31.02** Record REAPSELF package loading time
- [ ] **31.03** Measure cold prefill TPS
- [ ] **31.04** Measure warm prefill TPS
- [ ] **31.05** Measure sustained decode TPS
- [ ] **31.06** Record RAM/VRAM peak
- [ ] **31.07** Record GPU submissions per token
- [ ] **31.08** Measure cache hit ratio
- [ ] **31.09** Measure reconstruction throughput
- [ ] **31.10** Run R9700-only endurance
- [ ] **31.11** Run RX7800XT-only endurance
- [ ] **31.12** Run dual-GPU endurance
- [ ] **31.13** Run cancellation/device-loss storm
- [ ] **31.14** Verify source-bound all-green receipts
- [ ] **31.15** Freeze signed production certificate

## Promotion gate

Only advance any ledger to certified when source SHA, clean native build, complete CTest, numerical/logit receipts, actual R9700 and RX7800XT runs, GUI launcher E2E, bounded memory evidence, and frozen artifact hashes are present and valid. Fail closed when missing. **Do not infer completion from this file or count source hardening as runtime acceptance.**
