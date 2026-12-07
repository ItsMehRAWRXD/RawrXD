# RawrXD — 10 primary + 10 kicker batches (300 priority acceptance targets)

**Generated from:** [31 batches / 465 unique targets](./31_batch_465_target_ledger_20261207.md). This is a priority subset, **not a replacement** for the full release checklist or a declaration of implemented features.

**GitHub tracking:** [Issue #146](https://github.com/ItsMehRAWRXD/RawrXD/issues/146), [merged Wave 5 implementation PR #154](https://github.com/ItsMehRAWRXD/RawrXD/pull/154). Wave 5 source-target associations were recorded as 90/90, but original runtime certification remains 0/90 without passing receipts.

**Counting rule:** ten primary batches + ten additional kicker batches, fifteen unique acceptance targets per batch = **300 selected targets**. The other **165** from the 465-target master backlog remain mandatory for full end-to-end IDE completion. All items start unchecked: a commit alone is never equivalent to runtime PASS.

## Six-ledger next three priorities (3 of 15 each)

| Ledger | First | Second | Third |
| --- | --- | --- | --- |
| REAPSELF | 01.08 Verify GPU Fenwick decoder against CPU on every record | 01.11 Enforce host-only Beaconism admission in memoryless mode | 01.14 Connect device-resident reconstruction to consumers |
| Deep2 | 02.03 Report first-divergent token/op | 02.12 Verify multistep prefill-to-decode parity | 02.15 Issue R19/R20 native runtime acceptance receipts |
| Beaconism | 03.03 Coalesce same-tensor concurrent acquisitions | 03.06 Drain shutdown futures before destruction | 03.15 Certify live R9700/RX7800XT memory bounds |
| Original architecture | 04.06 Resolve real native backend entrypoints | 04.07 Exclude archived linker stubs | 04.15 Produce original architecture runtime certificate |
| Expanded IDE | 05.05 Test canonical GUI launcher from clean checkout | 05.13 Connect ScreenPilot vision inference | 05.15 Certify editor+AI+agent E2E workflow |
| Production release | 06.07 Build Win32 native Release cleanly | 06.09 Detect unresolved symbols and no-op stubs | 06.15 Publish only after all mandatory gates PASS |

Every priority above remains pending actual native execution and a source-bound receipt. Scope in each 15-target batch is a verified acceptance unit, not 15 code files or 15 promised commits.

## Primary batch 01 / 20 — REAPSELF (master 01/31)

- [ ] **01.01** `01.01` Prove package-only reconstruction with original GGUF absent
- [ ] **01.02** `01.02` Confirm RAW and ZERO codec byte parity
- [ ] **01.03** `01.03` Confirm CONSTANT and REPEAT codec byte parity
- [ ] **01.04** `01.04` Confirm DICTIONARY reference bounds
- [ ] **01.05** `01.05` Confirm BITPACK and DELTA parity
- [ ] **01.06** `01.06` Confirm RLE and LZ parity
- [ ] **01.07** `01.07` Prove range-entropy decoder exactness
- [ ] **01.08** `01.08` Verify GPU Fenwick decoder against CPU on every record
- [ ] **01.09** `01.09` Reject corrupt record before output publication
- [ ] **01.10** `01.10` Bound transient scratch workspace
- [ ] **01.11** `01.11` Enforce host-only Beaconism admission in memoryless mode
- [ ] **01.12** `01.12` Release generation-qualified reservations on every exit
- [ ] **01.13** `01.13` Verify package identity and L2 checksums
- [ ] **01.14** `01.14` Connect device-resident reconstruction to consumers
- [ ] **01.15** `01.15` Produce reproducible standalone REAPSELF certificate

## Primary batch 02 / 20 — Deep2 (master 02/31)

- [ ] **02.01** `02.01` Capture CPU reference prefill logits
- [ ] **02.02** `02.02` Capture native prefill logits
- [ ] **02.03** `02.03` Report first-divergent token/op
- [ ] **02.04** `02.04` Verify Q4_K lm_head GEMV parity
- [ ] **02.05** `02.05` Verify Q6_K dequant/GEMV parity
- [ ] **02.06** `02.06` Verify MXFP4 router/expert parity
- [ ] **02.07** `02.07` Complete SSM causal convolution
- [ ] **02.08** `02.08` Complete SSM recurrent update
- [ ] **02.09** `02.09` Complete gated attention parity
- [ ] **02.10** `02.10` Enable safe native Vulkan MoE routing
- [ ] **02.11** `02.11` Prove persistent KV read/write ownership
- [ ] **02.12** `02.12` Verify multistep prefill-to-decode parity
- [ ] **02.13** `02.13` Sustain dual-GPU decoding without fallback
- [ ] **02.14** `02.14` Measure decode TPS and memory at fixed SHA
- [ ] **02.15** `02.15` Issue R19/R20 native runtime acceptance receipts

## Primary batch 03 / 20 — Beaconism (master 03/31)

- [ ] **03.01** `03.01` Enforce generation-qualified admission/release
- [ ] **03.02** `03.02` Reject stale/double lease release
- [ ] **03.03** `03.03` Coalesce same-tensor concurrent acquisitions
- [ ] **03.04** `03.04` Preserve pinned residency through eviction
- [ ] **03.05** `03.05` Bound prefetch queue and cancellation
- [ ] **03.06** `03.06` Drain shutdown futures before destruction
- [ ] **03.07** `03.07` Verify reentrant observer callbacks
- [ ] **03.08** `03.08` Account RAM alignment and mapped bytes
- [ ] **03.09** `03.09` Account external GPU reservations
- [ ] **03.10** `03.10` Reject device-unsafe placement after quarantine
- [ ] **03.11** `03.11` Recover only drained device generations
- [ ] **03.12** `03.12` Track cross-GPU ownership and transfers
- [ ] **03.13** `03.13` Prove no memoryless host-to-GPU spill
- [ ] **03.14** `03.14` Stress concurrent session acquire/release
- [ ] **03.15** `03.15` Certify live R9700/RX7800XT memory bounds

## Primary batch 04 / 20 — Original Architecture (master 04/31)

- [ ] **04.01** `04.01` Use actual immutable file-backed tensor bytes
- [ ] **04.02** `04.02` Enforce transactional patch publication
- [ ] **04.03** `04.03` Reconstruct base before patch reapply
- [ ] **04.04** `04.04` Check patch toggle and removal rollback
- [ ] **04.05** `04.05` Bound base-plus-patch-plus-staging memory
- [ ] **04.06** `04.06` Resolve real native backend entrypoints
- [ ] **04.07** `04.07` Exclude archived linker stubs
- [ ] **04.08** `04.08` Validate model architecture metadata
- [ ] **04.09** `04.09` Connect canonical REAP ROM loader
- [ ] **04.10** `04.10` Connect native emulator execution
- [ ] **04.11** `04.11` Verify MASM symbol ownership
- [ ] **04.12** `04.12` Connect GPU tensor consumption
- [ ] **04.13** `04.13` Verify CPU/GPU architecture parity
- [ ] **04.14** `04.14` Test source-independent runtime reload
- [ ] **04.15** `04.15` Produce original architecture runtime certificate

## Primary batch 05 / 20 — Expanded IDE (master 05/31)

- [ ] **05.01** `05.01` Preserve dirty-state across failed save
- [ ] **05.02** `05.02` Restore active tab selection on load failure
- [ ] **05.03** `05.03` Validate all tab identity boundaries
- [ ] **05.04** `05.04` Recover UTF-8 and unsaved document sessions
- [ ] **05.05** `05.05` Test canonical GUI launcher from clean checkout
- [ ] **05.06** `05.06` Run Win32 terminal lifecycle smoke
- [ ] **05.07** `05.07` Run DAP launch/step/stop smoke
- [ ] **05.08** `05.08` Verify browser HTTPS and DOM
- [ ] **05.09** `05.09` Verify workspace indexing and file search
- [ ] **05.10** `05.10` Verify model selector and backend discovery
- [ ] **05.11** `05.11` Verify agent tool permissions and cancellation
- [ ] **05.12** `05.12` Connect Sunshine lifecycle to IDE
- [ ] **05.13** `05.13` Connect ScreenPilot vision inference
- [ ] **05.14** `05.14` Run repeated IDE cold-start and shutdown
- [ ] **05.15** `05.15` Certify editor+AI+agent E2E workflow

## Primary batch 06 / 20 — Production Release (master 06/31)

- [ ] **06.01** `06.01` Parse-check release verification scripts
- [ ] **06.02** `06.02` Reject certification without source SHA
- [ ] **06.03** `06.03` Verify receipt-to-source identity
- [ ] **06.04** `06.04` Check artifact length, checksum and mutation
- [ ] **06.05** `06.05` Preserve failed-job logs
- [ ] **06.06** `06.06` Generate CTest JUnit artifacts
- [ ] **06.07** `06.07` Build Win32 native Release cleanly
- [ ] **06.08** `06.08` Build Linux reference closure targets
- [ ] **06.09** `06.09` Detect unresolved symbols and no-op stubs
- [ ] **06.10** `06.10` Build independently reproducible package
- [ ] **06.11** `06.11` Inventory shipping binary dependencies
- [ ] **06.12** `06.12` Capture dual-GPU hardware receipts
- [ ] **06.13** `06.13` Perform clean-machine installer smoke
- [ ] **06.14** `06.14` Freeze signed release manifest and hashes
- [ ] **06.15** `06.15` Publish only after all mandatory gates PASS

## Primary batch 07 / 20 — Vulkan Q4/Q6 GEMV (master 07/31)

- [ ] **07.01** `07.01` Enumerate R9700 and RX7800XT physical adapters
- [ ] **07.02** `07.02` Verify PCI and vendor identity
- [ ] **07.03** `07.03` Validate Q4_K packed block geometry
- [ ] **07.04** `07.04` Verify Q4_K block-wise dot products
- [ ] **07.05** `07.05` Validate Q6_K scales and zero points
- [ ] **07.06** `07.06` Compare Vulkan GEMV output to scalar CPU
- [ ] **07.07** `07.07` Bound shader dispatch dimensions
- [ ] **07.08** `07.08` Reject zero-size dispatch
- [ ] **07.09** `07.09` Test 5632-to-32000 lm_head geometry
- [ ] **07.10** `07.10` Isolate first divergent reduction op
- [ ] **07.11** `07.11` Validate accumulator precision
- [ ] **07.12** `07.12` Test descriptor lifetime across dispatch
- [ ] **07.13** `07.13` Test async fence completion
- [ ] **07.14** `07.14` Benchmark warm/cold GPU decode
- [ ] **07.15** `07.15` Publish Q4/Q6 GPU parity receipt

## Primary batch 08 / 20 — SSM/Mamba Kernels (master 08/31)

- [ ] **08.01** `08.01` Discover SSM architecture in model metadata
- [ ] **08.02** `08.02` Map input projection tensor shapes
- [ ] **08.03** `08.03` Implement depthwise causal conv1d
- [ ] **08.04** `08.04` Verify convolution padding boundaries
- [ ] **08.05** `08.05` Verify recurrent scan state
- [ ] **08.06** `08.06` Handle state reset on new request
- [ ] **08.07** `08.07` Reject state dimension overflow
- [ ] **08.08** `08.08` Support chunked prefill
- [ ] **08.09** `08.09` Support token-by-token decode
- [ ] **08.10** `08.10` Synchronize SSM buffers with KV path
- [ ] **08.11** `08.11` Compare CPU and GPU SSM outputs
- [ ] **08.12** `08.12` Test two concurrent SSM sessions
- [ ] **08.13** `08.13` Test cancellation mid-scan
- [ ] **08.14** `08.14` Measure SSM throughput
- [ ] **08.15** `08.15` Publish SSM GPU certificate

## Primary batch 09 / 20 — Native MoE Stability (master 09/31)

- [ ] **09.01** `09.01` Validate expert count and active-expert metadata
- [ ] **09.02** `09.02` Compare router top-k indices
- [ ] **09.03** `09.03` Verify expert weight quantization
- [ ] **09.04** `09.04` Implement safe expert GEMV dispatch
- [ ] **09.05** `09.05` Verify routing permutation
- [ ] **09.06** `09.06` Implement bounded dispatch batching
- [ ] **09.07** `09.07` Synchronize expert output reduction
- [ ] **09.08** `09.08` Recover from injected device loss
- [ ] **09.09** `09.09` Quarantine only failing GPU
- [ ] **09.10** `09.10` Free stale command buffers
- [ ] **09.11** `09.11` Recompute state after fallback
- [ ] **09.12** `09.12` Test 24/128 expert reduction semantics
- [ ] **09.13** `09.13` Compare original/reduced coherent generation
- [ ] **09.14** `09.14` Run 1K-token MoE endurance
- [ ] **09.15** `09.15` Publish device-loss-free MoE receipt

## Primary batch 10 / 20 — GPU Entropy Decoder (master 10/31)

- [ ] **10.01** `10.01` Freeze CPU range-coder golden vectors
- [ ] **10.02** `10.02` Validate Fenwick update arithmetic
- [ ] **10.03** `10.03` Match Fenwick rescale threshold
- [ ] **10.04** `10.04` Verify initial range-code bytes
- [ ] **10.05** `10.05` Verify cumulative model lookup
- [ ] **10.06** `10.06` Verify bitstream termination
- [ ] **10.07** `10.07` Validate GPU block offsets
- [ ] **10.08** `10.08` Reject truncated block transfer
- [ ] **10.09** `10.09` Handle GPU decoder cancellation
- [ ] **10.10** `10.10` Compare all entropy blocks to CPU
- [ ] **10.11** `10.11` Investigate historical 563/566 failures
- [ ] **10.12** `10.12` Prohibit silent CPU fallback in certified path
- [ ] **10.13** `10.13` Reduce decoded host staging
- [ ] **10.14** `10.14` Verify GPU lease handoff
- [ ] **10.15** `10.15` Publish full-parity entropy receipt

## Kicker batch 11 / 20 — Dual GPU Placement (master 11/31)

- [ ] **11.01** `11.01` Record exact physical GPU identities
- [ ] **11.02** `11.02` Assign layers by available VRAM
- [ ] **11.03** `11.03` Enforce per-device residency limits
- [ ] **11.04** `11.04` Avoid duplicate tensor uploads
- [ ] **11.05** `11.05` Bind KV buffers to owning device
- [ ] **11.06** `11.06` Synchronize cross-device transfers
- [ ] **11.07** `11.07` Track command-buffer ownership
- [ ] **11.08** `11.08` Test draft/target split
- [ ] **11.09** `11.09` Test device-specific quarantine
- [ ] **11.10** `11.10` Rebalance after device loss
- [ ] **11.11** `11.11` Verify single-GPU fallback quality
- [ ] **11.12** `11.12` Run concurrent agent decode
- [ ] **11.13** `11.13` Measure dual-GPU throughput
- [ ] **11.14** `11.14` Measure transfer overhead
- [ ] **11.15** `11.15` Issue dual-GPU acceptance receipt

## Kicker batch 12 / 20 — CPU Reference Backend (master 12/31)

- [ ] **12.01** `12.01` Choose deterministic scalar baseline
- [ ] **12.02** `12.02` Validate Q4_K unpacking
- [ ] **12.03** `12.03` Validate Q6_K unpacking
- [ ] **12.04** `12.04` Validate MXFP4 decoding
- [ ] **12.05** `12.05` Verify norm operations
- [ ] **12.06** `12.06` Verify attention score and softmax
- [ ] **12.07** `12.07` Verify RoPE positions
- [ ] **12.08** `12.08` Verify MoE router and expert GEMV
- [ ] **12.09** `12.09` Verify SSM state updates
- [ ] **12.10** `12.10` Verify entropy decode reference
- [ ] **12.11** `12.11` Verify tokenizer encode/decode
- [ ] **12.12** `12.12` Measure thread scaling
- [ ] **12.13** `12.13` Detect nonfinite logits
- [ ] **12.14** `12.14` Check CPU fallback ownership
- [ ] **12.15** `12.15` Publish scalar reference hash

## Kicker batch 13 / 20 — KV Cache & Sessions (master 13/31)

- [ ] **13.01** `13.01` Reset KV metadata on new request
- [ ] **13.02** `13.02` Reject overflow at max position
- [ ] **13.03** `13.03` Isolate concurrent session KV
- [ ] **13.04** `13.04` Validate prefill-to-decode handoff
- [ ] **13.05** `13.05` Test per-token KV append
- [ ] **13.06** `13.06` Test attention over cached keys
- [ ] **13.07** `13.07` Test cache layout across GQA heads
- [ ] **13.08** `13.08` Handle cancellation cleanup
- [ ] **13.09** `13.09` Handle unload/reload cleanup
- [ ] **13.10** `13.10` Verify truncated-context policy
- [ ] **13.11** `13.11` Verify dual-GPU KV owner
- [ ] **13.12** `13.12` Test 100K-token metadata bounds
- [ ] **13.13** `13.13` Compare GPU/CPU cache parity
- [ ] **13.14** `13.14` Stress 1000 session reuses
- [ ] **13.15** `13.15` Publish KV lifecycle receipt

## Kicker batch 14 / 20 — Tokenizer & Streaming (master 14/31)

- [ ] **14.01** `14.01` Parse tokenizer metadata safely
- [ ] **14.02** `14.02` Validate vocabulary size
- [ ] **14.03** `14.03` Preserve architecture special tokens
- [ ] **14.04** `14.04` Handle Harmony and plain templates
- [ ] **14.05** `14.05` Verify token-to-byte decode
- [ ] **14.06** `14.06` Handle split UTF-8 sequences
- [ ] **14.07** `14.07` Reject invalid continuation bytes
- [ ] **14.08** `14.08` Handle cancellation mid-codepoint
- [ ] **14.09** `14.09` Apply EOS and stop sequences
- [ ] **14.10** `14.10` Prevent duplicate streamed bytes
- [ ] **14.11** `14.11` Verify server/client stream agreement
- [ ] **14.12** `14.12` Compare reference token IDs
- [ ] **14.13** `14.13` Test troublesome model templates
- [ ] **14.14** `14.14` Run long Unicode generation
- [ ] **14.15** `14.15` Publish tokenizer acceptance

## Kicker batch 15 / 20 — Architecture Support Matrix (master 15/31)

- [ ] **15.01** `15.01` Identify supported dense GPT model
- [ ] **15.02** `15.02` Identify Llama/Qwen attention
- [ ] **15.03** `15.03` Identify Nemotron hybrid blocks
- [ ] **15.04** `15.04` Identify GPT-OSS MoE
- [ ] **15.05** `15.05` Identify SSM/Mamba topology
- [ ] **15.06** `15.06` Validate tensor-name mapping
- [ ] **15.07** `15.07` Validate head count and GQA factors
- [ ] **15.08** `15.08` Validate layer index bounds
- [ ] **15.09** `15.09` Validate FFN dimensions
- [ ] **15.10** `15.10` Reject unsupported metadata explicitly
- [ ] **15.11** `15.11` Load known reference prompts
- [ ] **15.12** `15.12` Compare CPU logits
- [ ] **15.13** `15.13` Compare Vulkan logits
- [ ] **15.14** `15.14` Record per-family limitations
- [ ] **15.15** `15.15` Publish architecture support matrix

## Kicker batch 16 / 20 — Local API Server (master 16/31)

- [ ] **16.01** `16.01` Bind loopback server lifecycle
- [ ] **16.02** `16.02` Implement model listing
- [ ] **16.03** `16.03` Validate completion request JSON
- [ ] **16.04** `16.04` Validate chat template selection
- [ ] **16.05** `16.05` Stream valid SSE events
- [ ] **16.06** `16.06` Handle cancellation/disconnect
- [ ] **16.07** `16.07` Enforce concurrent request admission
- [ ] **16.08** `16.08` Reject oversized payloads
- [ ] **16.09** `16.09` Bound worker threads
- [ ] **16.10** `16.10` Provide model load/unload feedback
- [ ] **16.11** `16.11` Enforce authentication on exposed ports
- [ ] **16.12** `16.12` Validate tool-call responses
- [ ] **16.13** `16.13` Handle request timeouts
- [ ] **16.14** `16.14` Run sustained 100-client test
- [ ] **16.15** `16.15` Publish server compatibility receipt

## Kicker batch 17 / 20 — Agentic Runtime (master 18/31)

- [ ] **17.01** `18.01` Validate tool schema
- [ ] **17.02** `18.02` Check tool permission policy
- [ ] **17.03** `18.03` Bind authorized model endpoint
- [ ] **17.04** `18.04` Track per-agent conversation
- [ ] **17.05** `18.05` Constrain tool recursion
- [ ] **17.06** `18.06` Capture stdout/stderr separately
- [ ] **17.07** `18.07` Return exact process exit code
- [ ] **17.08** `18.08` Apply tool-call timeout
- [ ] **17.09** `18.09` Cancel spawned commands
- [ ] **17.10** `18.10` Prevent stale result reuse
- [ ] **17.11** `18.11` Support workspace file operations
- [ ] **17.12** `18.12` Support browser and debugger tools
- [ ] **17.13** `18.13` Test repeated tool-failure recovery
- [ ] **17.14** `18.14` Benchmark cold and warm runs
- [ ] **17.15** `18.15` Publish agent reliability receipt

## Kicker batch 18 / 20 — ScreenPilot Vision (master 22/31)

- [ ] **18.01** `22.01` Capture fresh screen frame
- [ ] **18.02** `22.02` Authenticate capture session
- [ ] **18.03** `22.03` Enforce user action permissions
- [ ] **18.04** `22.04` Reject stale screenshot
- [ ] **18.05** `22.05` Preserve monitor geometry
- [ ] **18.06** `22.06` Calibrate DPI scaling
- [ ] **18.07** `22.07` Support multi-monitor coordinates
- [ ] **18.08** `22.08` Connect actual vision model
- [ ] **18.09** `22.09` Generate structured observation
- [ ] **18.10** `22.10` Plan bounded actions
- [ ] **18.11** `22.11` Validate mouse coordinates
- [ ] **18.12** `22.12` Validate keyboard action policy
- [ ] **18.13** `22.13` Cancel in-progress action
- [ ] **18.14** `22.14` Stress see-reason-act loop
- [ ] **18.15** `22.15` Publish visual inference E2E receipt

## Kicker batch 19 / 20 — Sunshine Integration (master 23/31)

- [ ] **19.01** `23.01` Locate canonical Sunshine implementation
- [ ] **19.02** `23.02` Identify build target
- [ ] **19.03** `23.03` Link native IDE command
- [ ] **19.04** `23.04` Expose configuration surface
- [ ] **19.05** `23.05` Start and stop engine safely
- [ ] **19.06** `23.06` Validate capture/display pipeline
- [ ] **19.07** `23.07` Validate input routing
- [ ] **19.08** `23.08` Constrain network exposure
- [ ] **19.09** `23.09` Authenticate sessions
- [ ] **19.10** `23.10` Handle reconnect
- [ ] **19.11** `23.11` Handle display resolution change
- [ ] **19.12** `23.12` Handle encoder failure
- [ ] **19.13** `23.13` Test Windows runtime lifecycle
- [ ] **19.14** `23.14` Package required components
- [ ] **19.15** `23.15` Publish Sunshine acceptance

## Kicker batch 20 / 20 — CI, Stubs & Packaging (master 30/31)

- [ ] **20.01** `30.01` Record branch head SHA
- [ ] **20.02** `30.02` Deduplicate redundant CI triggers
- [ ] **20.03** `30.03` Compile clean Win32 Release
- [ ] **20.04** `30.04` Compile independent C++17 tests
- [ ] **20.05** `30.05` Register complete CTest suite
- [ ] **20.06** `30.06` Retain JUnit and failure logs
- [ ] **20.07** `30.07` Enumerate linked native symbols
- [ ] **20.08** `30.08` Identify reachable no-op stubs
- [ ] **20.09** `30.09` Replace production placeholders
- [ ] **20.10** `30.10` Exclude archived reference objects
- [ ] **20.11** `30.11` Inventory runtime dependencies
- [ ] **20.12** `30.12` Build portable artifact
- [ ] **20.13** `30.13` Generate artifact SHA-256 manifest
- [ ] **20.14** `30.14` Perform clean checkout smoke
- [ ] **20.15** `30.15` Block promotion on missing evidence

## Remaining required targets — not excluded by the 300-target priority subset

- **Master 17** — Colibri Provider: all 15 targets remain mandatory before full IDE certification
- **Master 19** — Debug Adapter: all 15 targets remain mandatory before full IDE certification
- **Master 20** — Integrated Terminal: all 15 targets remain mandatory before full IDE certification
- **Master 21** — Browser & WebView: all 15 targets remain mandatory before full IDE certification
- **Master 24** — REAP Model ROM: all 15 targets remain mandatory before full IDE certification
- **Master 25** — Universal Emulator: all 15 targets remain mandatory before full IDE certification
- **Master 26** — Canonical Model Loader: all 15 targets remain mandatory before full IDE certification
- **Master 27** — Runtime Hotpatching: all 15 targets remain mandatory before full IDE certification
- **Master 28** — TTS Engine: all 15 targets remain mandatory before full IDE certification
- **Master 29** — Configuration & Crypto: all 15 targets remain mandatory before full IDE certification
- **Master 31** — Performance, Soak & Certification: all 15 targets remain mandatory before full IDE certification

## Definition of done

Every target must have (1) source commit, (2) unit/integration test name, (3) passing CI run for the exact commit, (4) relevant CPU/AMD GPU/Windows GUI runtime receipt, (5) failure and fallback record, and (6) independent promotion evidence. CI queued, cancelled, skipped or failed is not PASS. Original launcher requires *actual native GUI startup*, not merely a dummy executable resolution fixture. Deep2 requires multistep reference parity, not only a green compile. Hold `PROMOTE=0` until every mandatory release receipt exists.
