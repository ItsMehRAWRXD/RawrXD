# RawrXD — batches 41–60, 10 primary + 10 kicker, 300 execution checks

**Pinned audit source:** `e2a53e49f0dc175d5bb489c89254d5a75edc7a3b` on 2026-12-07. This continuation defines **20 × 15 executable acceptance scenarios**. It is *not* a new claim of 300 unique unresolved features and is *not additive* to the existing 465-target master or the Batch 21–40 action overlay without mapping equivalent requirements. All new checkpoints start unchecked.

**Source authority:** [465 target master](./31_batch_465_target_ledger_20261207.md), [Batch 21–40 actions](./follow_on_batches_21_40_300_acceptance_actions_20261207.md), [36-system exit contract](./36_subsystem_backend_definition_of_done_20261207.md), [48 Beaconism gates](./complete_ide_subsystem_and_backend_exit_matrix_20261207.md). Keep original launcher, GPU parity, REAPSELF, agent reliability and distribution evidence gates active.

## Three initial checkpoints (3/15 scheduling per principal ledger, not 3/15 certified)

| Ledger | First | Second | Third |
|---|---|---|---|
| REAPSELF | W41.01 GGUF SHA | W41.10 package boot without GGUF | W41.15 coherence + hashes |
| Deep2 | W42.01 CPU logits | W42.02 native logits | W42.03 first divergent operator |
| Beaconism | W43.01 close admission | W43.02 reject acquires during drain | W43.03 source owner drain |
| Original architecture | W44.03 validate PE | W44.08 actual child path | W44.09 real window |
| Expanded IDE | W45.01 Unicode file open | W45.06 DAP launch | W45.15 AI edit-to-debug E2E |
| Production release | W46.01 freeze commit | W46.04 clean Win32 release | W46.15 release blocking gate |

## Rules for status and evidence

- **SOURCE_COMMITTED:** actual code change merged or exists on a reachable intended release path.
- **NATIVE_TEST_PASS:** observed real executable test on frozen source SHA with raw logs; not equivalent to hardware PASS.
- **HARDWARE_PASS:** R9700/RX7800 XT model/device evidence bound to exact source/artifact hash, if applicable.
- **PRODUCT_PASS:** release/GUI/installer functional acceptance beyond isolated contracts.
- Do not mark any checkbox complete from a proposed implementation, mergeable PR, queued CI, synthetic fixture, documentation, or example output.
- Compare open PR base and head SHAs before integration. Never force-push over concurrent work. Reconcile duplicate implementations and run independent native tests after conflict resolution.

## Batch 41 / primary — REAPSELF package-only execution

- [ ] **W41.01** Record original GGUF SHA and model architecture prior to packaging
- [ ] **W41.02** Run encoder from a clean checkout with pinned settings
- [ ] **W41.03** Verify every output tensor name is unique
- [ ] **W41.04** Reject zero-byte and overflowed tensor dimensions
- [ ] **W41.05** Validate all tensor source offsets against package bounds
- [ ] **W41.06** Verify RAW/ZERO/CONSTANT codecs byte for byte
- [ ] **W41.07** Verify REPEAT/RLE/DELTA/BITPACK codecs byte for byte
- [ ] **W41.08** Reject cyclic and out-of-range dictionary references
- [ ] **W41.09** Prove entropy block decode equals reference bytes
- [ ] **W41.10** Load package with original GGUF inaccessible
- [ ] **W41.11** Restore tokenizer metadata and reserved token IDs exactly
- [ ] **W41.12** Match model-layer/tensor mapping against source manifest
- [ ] **W41.13** Demonstrate CPU-only prompt-to-output forward execution
- [ ] **W41.14** Demonstrate GPU output with no silent correctness fallback
- [ ] **W41.15** Store coherent-generation, byte-parity and package-SHA receipts

## Batch 42 / primary — Deep2 operator and token parity

- [ ] **W42.01** Capture exact CPU reference logits at prefill position zero
- [ ] **W42.02** Capture native Vulkan logits from identical model and token IDs
- [ ] **W42.03** Report the first differing token and operator/layer index
- [ ] **W42.04** Compare token-one prefill hidden states
- [ ] **W42.05** Compare 32-token decode logits and argmax traces
- [ ] **W42.06** Verify RoPE angles, positions and masking against oracle
- [ ] **W42.07** Verify GQA group mapping for every head
- [ ] **W42.08** Compare attention softmax and output projection
- [ ] **W42.09** Compare FP32/FP16 normalization intermediates
- [ ] **W42.10** Verify Q4_K GEMV and lm_head output
- [ ] **W42.11** Verify Q6_K dequantization and GEMV output
- [ ] **W42.12** Verify MXFP4 router and expert contributions
- [ ] **W42.13** Reject all nonfinite intermediate and final logits
- [ ] **W42.14** Record performance and numerical thresholds in receipt
- [ ] **W42.15** Issue Deep2 parity certificate only for passing models

## Batch 43 / primary — Beaconism admission and lifetime

- [ ] **W43.01** Close admission before shutdown begins draining workers
- [ ] **W43.02** Reject both synchronous and asynchronous acquisition during drain
- [ ] **W43.03** Prove all inflight source owners remain alive until worker exit
- [ ] **W43.04** Reject duplicate lease release and stale generation
- [ ] **W43.05** Prevent lease reference-count overflow
- [ ] **W43.06** Coalesce same-tensor concurrent acquires
- [ ] **W43.07** Bound pending acquire and prefetch work queues
- [ ] **W43.08** Move external callback invocation beyond held residency locks
- [ ] **W43.09** Exercise observer reentrancy during unload and reset
- [ ] **W43.10** Reject reset when pinned leases remain
- [ ] **W43.11** Prove failed admission restores every accounting counter
- [ ] **W43.12** Prove stop/cancel drains all futures
- [ ] **W43.13** Run thousand-cycle init/acquire/shutdown regression
- [ ] **W43.14** Check zero leaked tasks and resident bytes after close
- [ ] **W43.15** Issue Beaconism lifecycle PASS only on real native receipts

## Batch 44 / primary — Original launcher and native GUI

- [ ] **W44.01** Confirm STARTUP.ps1 is present in shipping checkout
- [ ] **W44.02** Confirm BAT/CMD wrapper resolves canonical script
- [ ] **W44.03** Check Release candidate has correct PE machine type
- [ ] **W44.04** Reject Debug binary when Release explicitly requested
- [ ] **W44.05** Reject fabricated binary header and wrong architecture
- [ ] **W44.06** Verify executable SHA-256 equals launch receipt
- [ ] **W44.07** Resolve all paths containing spaces without quoting errors
- [ ] **W44.08** Observe child process ID and exact executable path
- [ ] **W44.09** Observe actual native window handle and ownership
- [ ] **W44.10** Verify visible interactive editor window
- [ ] **W44.11** Exercise startup failure and missing dependency messages
- [ ] **W44.12** Prove child exit code propagated to parent
- [ ] **W44.13** Close GUI and verify no orphaned child
- [ ] **W44.14** Launch from clean Windows user profile and checkout
- [ ] **W44.15** Issue original launcher acceptance bound to Windows build SHA

## Batch 45 / primary — Expanded IDE functional workflow

- [ ] **W45.01** Open UTF-8 source file and verify unchanged decode
- [ ] **W45.02** Save edited file and verify exact on-disk bytes
- [ ] **W45.03** Exercise dirty-tab recovery after cancelled close
- [ ] **W45.04** Open workspace and project explorer navigation
- [ ] **W45.05** Run integrated terminal and capture true process exit
- [ ] **W45.06** Display build diagnostics with source line locations
- [ ] **W45.07** Launch DAP with a valid native executable
- [ ] **W45.08** Set and hit a source breakpoint
- [ ] **W45.09** Step over and inspect variables and stack
- [ ] **W45.10** Cancel a running debugger session and verify cleanup
- [ ] **W45.11** Open HTTPS page and read rendered DOM title/body
- [ ] **W45.12** Select local Deep2 model and verify nonempty response
- [ ] **W45.13** Execute authenticated agent edit and inspect diff
- [ ] **W45.14** Run agent-originated compile and surface errors accurately
- [ ] **W45.15** Certify AI edit → compile → debug without external IDE

## Batch 46 / primary — Production build and distribution

- [ ] **W46.01** Freeze exact production closure commit for test run
- [ ] **W46.02** Clone repository afresh with only documented steps
- [ ] **W46.03** Resolve submodules and required toolchain versions
- [ ] **W46.04** Build real Win32 IDE Release target in clean directory
- [ ] **W46.05** Link without unresolved symbols or placeholder stubs
- [ ] **W46.06** Run Windows and Linux closure-wave CTest
- [ ] **W46.07** Run static checks for release verifier syntax
- [ ] **W46.08** Run independent security and malformed-input controls
- [ ] **W46.09** Verify original launcher starts built artifact
- [ ] **W46.10** Verify package manifest lists every required executable
- [ ] **W46.11** Measure runtime dependency and licensing inventory
- [ ] **W46.12** Build portable distribution and verify content hashes
- [ ] **W46.13** Install, launch, upgrade and uninstall on fresh profile
- [ ] **W46.14** Validate rollback and recovery on failed upgrade
- [ ] **W46.15** Block publication unless all mandatory evidence records pass

## Batch 47 / primary — SSM/Mamba hybrid forward

- [ ] **W47.01** Document per-layer SSM/attention topology from model metadata
- [ ] **W47.02** Compute full input projections from real weights
- [ ] **W47.03** Implement depthwise causal convolution across token history
- [ ] **W47.04** Compare convolution output to CPU reference
- [ ] **W47.05** Maintain recurrent state per request and layer
- [ ] **W47.06** Apply gating and normalization in correct order
- [ ] **W47.07** Compute output projection without host-only hidden step
- [ ] **W47.08** Prove Vulkan convolution shader descriptor bounds
- [ ] **W47.09** Prove Vulkan recurrent update shader synchronization
- [ ] **W47.10** Reset recurrent state between requests
- [ ] **W47.11** Preserve state through multi-token prefill and decode
- [ ] **W47.12** Propagate cancellation to queued recurrent dispatches
- [ ] **W47.13** Reject nonfinite state and tensor shape mismatches
- [ ] **W47.14** Test representative hybrid model from package-only boot
- [ ] **W47.15** Remove certified-mode CPU fallback only after parity proof

## Batch 48 / primary — MoE routing and expert correctness

- [ ] **W48.01** Read expert count and top-K metadata from actual architecture
- [ ] **W48.02** Compute stable router logits and top-K order
- [ ] **W48.03** Normalize expert weights according to model contract
- [ ] **W48.04** Bind expert identity to correct tensor and shard
- [ ] **W48.05** Admit expert residency before command submission
- [ ] **W48.06** Run Q4/Q6 expert GEMV for valid matrix shape
- [ ] **W48.07** Run MXFP4 expert path without format ambiguity
- [ ] **W48.08** Aggregate expert results in deterministic order
- [ ] **W48.09** Compare CPU and Vulkan router indices per token
- [ ] **W48.10** Compare CPU and Vulkan expert output vectors
- [ ] **W48.11** Validate output after expert cache eviction
- [ ] **W48.12** Exercise simultaneous multi-agent expert requests
- [ ] **W48.13** Simulate device loss without stale expert reuse
- [ ] **W48.14** Run sustained native MoE generation on both AMD GPUs
- [ ] **W48.15** Certify only after no-device-loss numeric parity

## Batch 49 / primary — GPU entropy decoder

- [ ] **W49.01** Compile shader with required glslc toolchain
- [ ] **W49.02** Record shader source SHA and SPIR-V SHA
- [ ] **W49.03** Validate descriptor layouts against host ABI
- [ ] **W49.04** Validate push constant offsets and sizes
- [ ] **W49.05** Verify entropy input and output buffer size checks
- [ ] **W49.06** Verify GPU writes completion status before CPU read
- [ ] **W49.07** Match entropy decoder initialization with CPU oracle
- [ ] **W49.08** Match Fenwick tree symbol lookup across all records
- [ ] **W49.09** Match range renormalization at edge boundaries
- [ ] **W49.10** Match full block bytes against CPU decoder
- [ ] **W49.11** Reject truncated and corrupt input without publication
- [ ] **W49.12** Decode multi-block package with asynchronous tickets
- [ ] **W49.13** Verify GPU ticket cancellation and resource retirement
- [ ] **W49.14** Demonstrate no CPU fallback in GPU certification mode
- [ ] **W49.15** Produce R9700 physical entropy evidence

## Batch 50 / primary — Agent/provider runtime correctness

- [ ] **W50.01** Return unavailable when both Deep2 and fallback backend are unhealthy
- [ ] **W50.02** Prefer healthy Deep2 over healthy fallback in automatic mode
- [ ] **W50.03** Record failover only after confirming healthy backup
- [ ] **W50.04** Keep per-request failover evidence from leaking across requests
- [ ] **W50.05** Deny mid-stream switch after tokens have been delivered
- [ ] **W50.06** Do not replay tools with committed side effects
- [ ] **W50.07** Validate provider capability and selected model identity
- [ ] **W50.08** Verify local model listing does not invent backends
- [ ] **W50.09** Preserve SSE token ordering and terminal event
- [ ] **W50.10** Propagate transport timeout and cancellation
- [ ] **W50.11** Validate tool schemas and required permissions
- [ ] **W50.12** Record truthful tool exit status and stderr
- [ ] **W50.13** Test provider unload/reload recovery
- [ ] **W50.14** Repeat multi-turn edit/build/test agent tasks
- [ ] **W50.15** Issue backend reliability certificate from real workload logs

## Batch 51 / kicker — Beaconism memoryless mode kicker

- [ ] **W51.01** Disable persistent per-token history in user-requested memoryless mode
- [ ] **W51.02** Track package identity separately from request history
- [ ] **W51.03** Bound scratch reconstruction memory independently of KV
- [ ] **W51.04** Ensure decoded host buffers stay on host unless admitted
- [ ] **W51.05** Reject stale prediction after model unload
- [ ] **W51.06** Clear per-model access histories on package switch
- [ ] **W51.07** Reject speculative prefetch that evicts active pinned work
- [ ] **W51.08** Release device allocations after final fence
- [ ] **W51.09** Prove RAM high-water against configured budget
- [ ] **W51.10** Prove both GPU VRAM high-water limits
- [ ] **W51.11** Exercise active requests while swapping packages
- [ ] **W51.12** Reject stale in-flight package identity after reset
- [ ] **W51.13** Run 128-token package-only session
- [ ] **W51.14** Run 512-token sustained package-only session
- [ ] **W51.15** Prove no state survives full shutdown

## Batch 52 / kicker — Package corruption and integrity kicker

- [ ] **W52.01** Reject malformed package magic and unsupported version
- [ ] **W52.02** Reject incomplete header before tensor access
- [ ] **W52.03** Reject duplicate tensor names after normalization
- [ ] **W52.04** Reject row/block geometry arithmetic overflow
- [ ] **W52.05** Reject out-of-bounds tensor payload offsets
- [ ] **W52.06** Reject cycles and excessive dictionary reference depth
- [ ] **W52.07** Reject mismatched reconstructed byte counts
- [ ] **W52.08** Reject corrupt entropy end markers
- [ ] **W52.09** Reject decompression that exceeds allocated output
- [ ] **W52.10** Validate package content SHA against receipt
- [ ] **W52.11** Validate cache L2 payload checksum on retrieval
- [ ] **W52.12** Quarantine corrupt cache without touching source package
- [ ] **W52.13** Reject symlink or path traversal outside allowed roots
- [ ] **W52.14** Prove interruption does not publish partial package
- [ ] **W52.15** Restore valid package without relying on corrupted cache

## Batch 53 / kicker — Exact dual AMD GPU placement kicker

- [ ] **W53.01** Enumerate Radeon AI PRO R9700 by stable physical identity
- [ ] **W53.02** Enumerate RX 7800 XT by stable physical identity
- [ ] **W53.03** Reject vendor/device-only match when exact identity is required
- [ ] **W53.04** Record distinct RAM and VRAM budgets for each GPU
- [ ] **W53.05** Bind every shader pipeline to owning physical device
- [ ] **W53.06** Partition model layers according to validated capacity
- [ ] **W53.07** Record real cross-device tensor transfer requirements
- [ ] **W53.08** Wait for producer fences before consumer dispatch
- [ ] **W53.09** Never retire in-flight source device buffers
- [ ] **W53.10** Deny allocations on quarantined device
- [ ] **W53.11** Recover unaffected device when one GPU is lost
- [ ] **W53.12** Verify layer-plan replay after model reload
- [ ] **W53.13** Measure output numerical parity across placements
- [ ] **W53.14** Measure sustained decode with both GPUs active
- [ ] **W53.15** Publish dual AMD hardware identity and raw logs

## Batch 54 / kicker — Debugger and terminal robustness kicker

- [ ] **W54.01** Verify debuggee process identity at launch
- [ ] **W54.02** Validate breakpoint source path normalization
- [ ] **W54.03** Deliver stop events only for active debug session
- [ ] **W54.04** Exercise step-in and step-out on nontrivial frame
- [ ] **W54.05** Inspect stack and variables after valid stop
- [ ] **W54.06** Reject evaluate requests after detach
- [ ] **W54.07** Restore UI after debug launch failure
- [ ] **W54.08** Terminate orphan debuggee processes
- [ ] **W54.09** Run terminal commands from requested workspace cwd
- [ ] **W54.10** Separate terminal stdout and stderr streams
- [ ] **W54.11** Preserve exact command exit code and signal
- [ ] **W54.12** Cancel long-running terminal process tree
- [ ] **W54.13** Handle command path containing spaces
- [ ] **W54.14** Repeat 100 attach/detach sessions without leaks
- [ ] **W54.15** Collect GUI debugger and terminal acceptance artifacts

## Batch 55 / kicker — ScreenPilot and Sunshine integration kicker

- [ ] **W55.01** Locate canonical ScreenPilot capture executable path
- [ ] **W55.02** Record capture permission and target window identity
- [ ] **W55.03** Capture real frames with DPI-correct dimensions
- [ ] **W55.04** Reject stale or wrong-window screen frames
- [ ] **W55.05** Load supported vision model through active backend
- [ ] **W55.06** Generate grounded screen interpretation from frame
- [ ] **W55.07** Require authorization for input events
- [ ] **W55.08** Map model-target coordinates to correct monitor
- [ ] **W55.09** Confirm action success through new captured frame
- [ ] **W55.10** Stop capture and release handles on cancellation
- [ ] **W55.11** Identify real Sunshine engine source and build owner
- [ ] **W55.12** Prove Sunshine capture/encode/network start
- [ ] **W55.13** Prove loopback input protocol and permissions
- [ ] **W55.14** Disconnect/reconnect without stale session ownership
- [ ] **W55.15** Certify advertised vision and Sunshine E2E paths

## Batch 56 / kicker — Original ROM and emulator integration kicker

- [ ] **W56.01** Identify active emulator entrypoint in production build graph
- [ ] **W56.02** Define supported ISA/ROM execution contract
- [ ] **W56.03** Reject unsupported machine architecture early
- [ ] **W56.04** Validate ROM header length and version
- [ ] **W56.05** Bind ROM metadata to model/package identity
- [ ] **W56.06** Load test ROM bytes without legacy GGUF dependency
- [ ] **W56.07** Run deterministic register and memory state transition
- [ ] **W56.08** Test traps and invalid opcodes without crash
- [ ] **W56.09** Confirm memory bounds and stack ownership
- [ ] **W56.10** Verify emulated IO and host permission boundary
- [ ] **W56.11** Exercise reset and replay with deterministic result
- [ ] **W56.12** Test saved ROM and model metadata round trip
- [ ] **W56.13** Call real Deep2 backend through canonical adapter
- [ ] **W56.14** Run real IDE-to-emulator session smoke
- [ ] **W56.15** Certify only executable integrated ROM/emulator paths

## Batch 57 / kicker — Security and dependency verification kicker

- [ ] **W57.01** Inventory third-party libraries in shipping build graph
- [ ] **W57.02** Verify every shipped dependency license obligation
- [ ] **W57.03** Validate stored credentials never appear in logs
- [ ] **W57.04** Reject path traversal in workspace and package readers
- [ ] **W57.05** Validate agent tool permission boundaries
- [ ] **W57.06** Prevent shell argument injection in launch wrapper
- [ ] **W57.07** Verify cryptographic nonce uniqueness if encryption used
- [ ] **W57.08** Fail closed on invalid authentication tags
- [ ] **W57.09** Validate model provenance and checksum separation
- [ ] **W57.10** Reject loading unsigned/untrusted executable artifacts by default
- [ ] **W57.11** Test local API authentication and concurrency caps
- [ ] **W57.12** Verify release manifest hash against actual binary
- [ ] **W57.13** Record hardware and source identity without personal secrets
- [ ] **W57.14** Exercise malicious prompt/tool output boundaries
- [ ] **W57.15** Store security test evidence under frozen source SHA

## Batch 58 / kicker — Performance and endurance kicker

- [ ] **W58.01** Measure cold model load with fixed package
- [ ] **W58.02** Measure warm model load with stable cache
- [ ] **W58.03** Measure deterministic prefill tokens per second
- [ ] **W58.04** Measure decode tokens per second after warmup
- [ ] **W58.05** Measure first-token latency distribution
- [ ] **W58.06** Run exact 128-token stress sample
- [ ] **W58.07** Run exact 512-token stress sample
- [ ] **W58.08** Run exact 1024-token stress sample
- [ ] **W58.09** Run >32K context under declared support limits
- [ ] **W58.10** Run six concurrent local agent requests
- [ ] **W58.11** Repeat cancellation and restart under load
- [ ] **W58.12** Repeat model swaps until stable resident footprint
- [ ] **W58.13** Record CPU RAM high-water and page faults
- [ ] **W58.14** Record each AMD VRAM high-water and device losses
- [ ] **W58.15** Run extended soak and compare baseline to latest SHA

## Batch 59 / kicker — CI and receipt authority kicker

- [ ] **W59.01** Pin workflow checkout SHA to tested commit
- [ ] **W59.02** Reject receipt without explicit source SHA
- [ ] **W59.03** Reject receipt without exact binary artifact hash
- [ ] **W59.04** Reject receipts claiming absent or failed tests
- [ ] **W59.05** Reject duplicate evidence identifiers
- [ ] **W59.06** Reject malformed JSON and duplicate object keys
- [ ] **W59.07** Reject timestamps outside allowed run window
- [ ] **W59.08** Reject mismatched hardware IDs for GPU gates
- [ ] **W59.09** Bind every evidence record to a canonical target ID
- [ ] **W59.10** Distinguish source compilation from runtime execution
- [ ] **W59.11** Distinguish CPU parity from Vulkan parity
- [ ] **W59.12** Verify CTest raw results against claimed PASS
- [ ] **W59.13** Retain failing logs as first-class artifacts
- [ ] **W59.14** Regenerate release summary only from verified receipts
- [ ] **W59.15** Block production authority on any mandatory FAIL

## Batch 60 / kicker — Release candidate final kicker

- [ ] **W60.01** Freeze one authoritative integrated SHA after PR reconciliation
- [ ] **W60.02** Verify closure and shipping branch release identity
- [ ] **W60.03** Build all native Win32 and required Linux targets cleanly
- [ ] **W60.04** Run all mandatory positive and negative CTests
- [ ] **W60.05** Certify REAP/REAPSELF integrity and semantic generation
- [ ] **W60.06** Certify Deep2 CPU/Vulkan parity at supported architecture matrix
- [ ] **W60.07** Certify Beaconism physical ownership and cancellation
- [ ] **W60.08** Certify original executable launcher/window close
- [ ] **W60.09** Certify integrated editor and DAP/terminal/browser workflow
- [ ] **W60.10** Certify local agent/backend reliability tests
- [ ] **W60.11** Certify ScreenPilot and Sunshine if shipping claims require them
- [ ] **W60.12** Certify ROM/emulator if included in release
- [ ] **W60.13** Certify package, installer, upgrade and rollback
- [ ] **W60.14** Verify all release receipts bind identical binary and source SHAs
- [ ] **W60.15** Authorize production release only after zero blocking gates

## Required final release sequence

1. Consolidate already integrated fixes, resolve historical overlapping PRs, and freeze a source SHA.
2. Close memoryless REAPSELF package correctness, GPU entropy parity, Deep2 SSM/MoE/GQA and dual-GPU residency gaps.
3. Prove editor/launcher and backend integration under clean Windows with real binary/process/window receipts.
4. Validate the 48 Beaconism obligations and all 36 subsystem exit gates from the authoritative matrices.
5. Certify reproducible installer and all required hardware and software logs before marking a release complete.

**Expected initial status:** 0/300 verification checks certified by this *document*. Existing validated work can later be mapped with specific evidence; this file does not revoke independent real past receipts, and it does not manufacture new ones.

## Closure wave implementation overlay — source contributions, NOT acceptance passes

This wave reconciled the existing 300 checks instead of creating another duplicate 300-item requirement set. The following source and regression contributions are assigned to the six ledgers. All numbered checkboxes above remain unchecked; actual Windows/AMD acceptance and fixed-revision CI receipts remain mandatory.

| Ledger | Source contribution 1 | Source contribution 2 | Source contribution 3 | Related batch checks | Status |
|---|---|---|---|---|---|
| REAPSELF | Container encoder-directory preflight before serialization | Reject cyclic/self dictionary references and inconsistent byte offsets | Negative serialization tests preserve valid subsequent builds | W41.08, W52.04, W52.07 | SOURCE_COMMITTED; native codec test pending |
| Deep2 | No overlapping/phantom dual-GPU ranges | VRAM-estimate gate and bounded recut, CPU-tail integrity | Immutable-source restore exception and patch rollback handling | W53.06, W53.12, W42.15 | SOURCE_COMMITTED; numerical/GPU tests pending |
| Beaconism | Saturating eviction telemetry | Validated idle eviction device index | Quarantine reroutes demand and refuses premature device recovery | W43.04, W53.10, W53.11 | SOURCE_COMMITTED; real hardware stress pending |
| Original architecture | Reject incorrect PE architecture | Reject DLL masquerading as IDE executable | Negative launcher process tests for malformed candidates | W44.03, W44.05, W44.11 | SOURCE_COMMITTED; real GUI launch pending |
| Expanded IDE | Preserve multiple pending source breakpoints per file | Deduplicate invalid/duplicate lines and support exact erase | Register CTest and pass 11 portable assertions on exact Git blobs | W54.02, W45.08, W54.14 | SOURCE_COMMITTED; source breakpoint installation/100-session tests pending |
| Production release | Verify exactly 20 × 15 W41–W60 action IDs | Verify 48 separate Beaconism BEA-01..BEA-48 obligations | Add malformed/missing/duplicate/premature-completion negative controls to push CI | W46.06, W59.09, W59.15 | SOURCE_COMMITTED; complete release gate pending |

Portable local evidence for the expanded IDE: three fetched Git blobs SHA-1 matched compiled local files. `g++ -std=c++17 -Wall -Wextra -Wpedantic -Werror` passed the pending-breakpoint regression with `DAP_PENDING_BREAKPOINTS_FAIL=0` (11 checks). This is not native debuggee execution, symbol resolution or installed source breakpoint parity.

For complete scope use [the 48 Beaconism obligations](./complete_ide_subsystem_and_backend_exit_matrix_20261207.md), [the 36-area release definition of done](./36_subsystem_backend_definition_of_done_20261207.md), and [the 465-target certification ledger](./31_batch_465_target_ledger_20261207.md). No feature or subsystem is released by the presence of these documents alone.
