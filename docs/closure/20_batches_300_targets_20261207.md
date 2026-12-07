# RawrXD — 20 implementation closure batches (300 individually testable targets)

**Branch:** `codex/reap-production-closure` | **Scope:** 10 primary + 10 kicker batches, 15 targets per batch. These **300 priority targets are a scheduling/acceptance subset of the canonical 31-batch/465-target master ledger**, not an extra 300 to add on top. This document is **not proof of implementation or completion**. For authoritative IDs and no-double-count accounting, see [the canonical 20-batch priority mapping](./20_batch_300_target_priority_execution_20261207.md) and [the 465-target master ledger](./31_batch_465_target_ledger_20261207.md).

**Evidence rule:** leave every box unchecked until a code SHA, clean build, independent test, measured runtime result, and applicable hardware acceptance receipt are attached. `PROMOTE=0` until release gates pass. Source-only changes do not certify GPUs, GUI launchers, emulator/ROM, Sunshine or ScreenPilot.

## Primary batch 01 — REAPSELF model package

Source anchor(s): `src/deep2/ReapSelfContainedCodec.hpp`.

- [ ] **B01.01** Validate package v2 headers
- [ ] **B01.02** Bound tensor name and shape directories
- [ ] **B01.03** Reject overlapping logical records
- [ ] **B01.04** Reconstruct RAW and ZERO exactly
- [ ] **B01.05** Reconstruct CONSTANT and REPEAT exactly
- [ ] **B01.06** Reconstruct DICTIONARY references exactly
- [ ] **B01.07** Verify BITPACK and DELTA parity
- [ ] **B01.08** Reject truncated RLE and LZ data
- [ ] **B01.09** Prove CPU range-entropy bit exactness
- [ ] **B01.10** Resolve all GPU entropy parity failures
- [ ] **B01.11** Bound scratch and disk cache admission
- [ ] **B01.12** Prevent concurrent package file cursor races
- [ ] **B01.13** Zero partial memoryless output after failure
- [ ] **B01.14** Connect device-resident decode to model forward
- [ ] **B01.15** Certify package-only generation without GGUF

## Primary batch 02 — Deep2 native runtime

Source anchor(s): `src/deep2/Deep2Engine_GpuForward.cpp`.

- [ ] **B02.01** Freeze exact model and tokenizer identity
- [ ] **B02.02** Capture scalar CPU logits
- [ ] **B02.03** Capture native Vulkan logits
- [ ] **B02.04** Compare every prefill position
- [ ] **B02.05** Report first divergent layer and operation
- [ ] **B02.06** Verify Q4_K output-projection GEMV
- [ ] **B02.07** Verify Q6_K GPU reductions
- [ ] **B02.08** Verify MXFP4 expert outputs
- [ ] **B02.09** Implement native SSM causal convolution
- [ ] **B02.10** Implement native SSM state recurrence
- [ ] **B02.11** Complete gated-attention parity
- [ ] **B02.12** Enable stable native Vulkan MoE
- [ ] **B02.13** Verify KV cache prefill-to-decode ownership
- [ ] **B02.14** Run dual-GPU sustained decode without fallback
- [ ] **B02.15** Certify real native inference on target devices

## Primary batch 03 — Beaconism residency

Source anchor(s): `src/deep2/BeaconismResidency.h`.

- [ ] **B03.01** Prove model-bound block keys
- [ ] **B03.02** Use atomic generation-qualified leases
- [ ] **B03.03** Reject duplicate retirement identities
- [ ] **B03.04** Reject stale and zero generations
- [ ] **B03.05** Coalesce concurrent tensor acquisitions
- [ ] **B03.06** Protect pinned and in-flight buffers
- [ ] **B03.07** Bound predictive access histories
- [ ] **B03.08** Account host and device allocations
- [ ] **B03.09** Prevent host-only GPU spill
- [ ] **B03.10** Drain prefetch workers at teardown
- [ ] **B03.11** Test callback reentrancy without deadlock
- [ ] **B03.12** Quarantine and recover only drained GPUs
- [ ] **B03.13** Verify cross-GPU relocation and ownership
- [ ] **B03.14** Run 1000-agent-lease stress with cancellation
- [ ] **B03.15** Certify memoryless bounded RAM and VRAM

## Primary batch 04 — Original architecture ROM/emulator

Source anchor(s): `src/deep2/OutOfCoreRuntime.cpp`.

- [ ] **B04.01** Load actual immutable tensor bytes
- [ ] **B04.02** Verify source file bounds
- [ ] **B04.03** Account tensor patch staging RAM
- [ ] **B04.04** Make patch installation transactional
- [ ] **B04.05** Handle aliased patch input safely
- [ ] **B04.06** Restore disabled patches from source
- [ ] **B04.07** Validate architecture metadata
- [ ] **B04.08** Finish ROM container loader
- [ ] **B04.09** Verify ROM source independence
- [ ] **B04.10** Identify real emulator target ABI
- [ ] **B04.11** Implement executable instruction dispatch
- [ ] **B04.12** Connect emulator to native IDE debugger
- [ ] **B04.13** Resolve owned MASM externals
- [ ] **B04.14** Verify CPU versus Vulkan architecture parity
- [ ] **B04.15** Publish ROM and emulator execution receipts

## Primary batch 05 — Expanded Win32 editor

Source anchor(s): `src/ide_window.cpp`.

- [ ] **B05.01** Produce clean native GUI binary
- [ ] **B05.02** Round-trip UTF-8 file text
- [ ] **B05.03** Support BOM and Unicode paths
- [ ] **B05.04** Preserve dirty-state on failed save
- [ ] **B05.05** Write atomically without data loss
- [ ] **B05.06** Recover modified tabs from session
- [ ] **B05.07** Validate tab IDs and focus
- [ ] **B05.08** Verify file tree and workspace operations
- [ ] **B05.09** Verify find replace and search
- [ ] **B05.10** Verify completion and diagnostics
- [ ] **B05.11** Integrate DAP debugging
- [ ] **B05.12** Integrate terminal exit status
- [ ] **B05.13** Connect model selection and agents
- [ ] **B05.14** Run real Windows GUI startup shutdown
- [ ] **B05.15** Publish end-to-end editor acceptance

## Primary batch 06 — Production release

Source anchor(s): `scripts/verify_deep2_release_evidence.ps1`.

- [ ] **B06.01** Bind evidence to source SHA
- [ ] **B06.02** Parse check PowerShell tools
- [ ] **B06.03** Validate manifest schema
- [ ] **B06.04** Verify file lengths and hashes
- [ ] **B06.05** Reject placeholder and empty receipts
- [ ] **B06.06** Reject redirected or unsafe artifacts
- [ ] **B06.07** Run full Windows CTest
- [ ] **B06.08** Run full Linux CTest
- [ ] **B06.09** Retain JUnit and build logs
- [ ] **B06.10** Prove clean Win32 Release build
- [ ] **B06.11** Prove portable dependencies
- [ ] **B06.12** Run dual-AMD-GPU hardware probes
- [ ] **B06.13** Test clean-machine installation
- [ ] **B06.14** Freeze signed artifact inventory
- [ ] **B06.15** Keep PROMOTE zero until certified

## Primary batch 07 — Vulkan device backend

Source anchor(s): `src/deep2/vulkan_compute.cpp`.

- [ ] **B07.01** Enumerate physical devices and queues
- [ ] **B07.02** Validate descriptor binding layouts
- [ ] **B07.03** Bound dispatch counts
- [ ] **B07.04** Validate buffer alignment
- [ ] **B07.05** Track shader object lifetimes
- [ ] **B07.06** Implement Q4_K kernels
- [ ] **B07.07** Implement Q6_K kernels
- [ ] **B07.08** Implement BF16 and MXFP4 conversions
- [ ] **B07.09** Validate stable softmax and norm
- [ ] **B07.10** Verify async tickets and fences
- [ ] **B07.11** Prevent unsubmitted stale readback
- [ ] **B07.12** Test device-loss quarantine
- [ ] **B07.13** Measure warm dispatch latency
- [ ] **B07.14** Compare every op to CPU oracle
- [ ] **B07.15** Certify each AMD device driver path

## Primary batch 08 — Hybrid SSM and MoE

Source anchor(s): `src/deep2/Deep2MoeRouter.hpp`.

- [ ] **B08.01** Discover hybrid architecture metadata
- [ ] **B08.02** Validate SSM convolution shapes
- [ ] **B08.03** Implement GPU causal conv1d
- [ ] **B08.04** Implement selective recurrent scan
- [ ] **B08.05** Reset recurrent state per session
- [ ] **B08.06** Synchronize recurrent buffers
- [ ] **B08.07** Verify gated norm and output projection
- [ ] **B08.08** Validate router top-k choice
- [ ] **B08.09** Validate expert weight shapes
- [ ] **B08.10** Implement native expert GEMV
- [ ] **B08.11** Synchronize expert output reduction
- [ ] **B08.12** Handle MoE GPU device loss
- [ ] **B08.13** Compare coherent reduced model text
- [ ] **B08.14** Run 1024-token hybrid endurance
- [ ] **B08.15** Issue SSM and MoE numeric certificates

## Primary batch 09 — Model loader and formats

Source anchor(s): `src/model_loader`.

- [ ] **B09.01** Discover GGUF shards safely
- [ ] **B09.02** Identify REAP and REAPSELF containers
- [ ] **B09.03** Validate model content identity
- [ ] **B09.04** Reject tensor geometry overflows
- [ ] **B09.05** Parse supported tokenizer templates
- [ ] **B09.06** Load Q4_0 tensors
- [ ] **B09.07** Load Q4_K tensors
- [ ] **B09.08** Load Q6_K tensors
- [ ] **B09.09** Load MXFP4 tensors
- [ ] **B09.10** Reject unsupported quantization
- [ ] **B09.11** Load package without original GGUF
- [ ] **B09.12** Support cancellable load and unload
- [ ] **B09.13** Avoid stale model cache aliases
- [ ] **B09.14** Test corrupt model recovery
- [ ] **B09.15** Publish model-format matrix

## Primary batch 10 — Provider and agent routing

Source anchor(s): `src/agentic/BackendRouter.cpp`.

- [ ] **B10.01** Discover actual Deep2 endpoint
- [ ] **B10.02** Discover Colibri and Ollama endpoints
- [ ] **B10.03** Report provider health truthfully
- [ ] **B10.04** Select requested model consistently
- [ ] **B10.05** Avoid hidden CPU fallback
- [ ] **B10.06** Validate request JSON and response schema
- [ ] **B10.07** Stream complete SSE frames
- [ ] **B10.08** Cancel in-flight generation
- [ ] **B10.09** Enforce concurrent request budgets
- [ ] **B10.10** Bound agent tool permissions
- [ ] **B10.11** Report process exit codes
- [ ] **B10.12** Test network and model failures
- [ ] **B10.13** Restore agent context safely
- [ ] **B10.14** Run repeated autonomous tool workflows
- [ ] **B10.15** Certify provider and agent behavior

## Kicker batch 11 — ScreenPilot vision

Source anchor(s): `src/computer_use`.

- [ ] **B11.01** Trace source of screenshot frames
- [ ] **B11.02** Capture actual display contents
- [ ] **B11.03** Validate monitor pixel coordinates
- [ ] **B11.04** Handle DPI and rotated screens
- [ ] **B11.05** Connect a vision-capable model
- [ ] **B11.06** Reject stale screenshots
- [ ] **B11.07** Enforce user-authorized actions
- [ ] **B11.08** Validate mouse click targets
- [ ] **B11.09** Validate keyboard focus
- [ ] **B11.10** Cancel computer actions safely
- [ ] **B11.11** Prevent tool-output instruction injection
- [ ] **B11.12** Test capture permission denial
- [ ] **B11.13** Stress repeated see-act loops
- [ ] **B11.14** Measure visual reasoning latency
- [ ] **B11.15** Produce actual ScreenPilot E2E receipt

## Kicker batch 12 — Sunshine remote engine

Source anchor(s): `src/gui`.

- [ ] **B12.01** Identify source and build target
- [ ] **B12.02** Verify nonstub integration entrypoints
- [ ] **B12.03** Start and stop engine cleanly
- [ ] **B12.04** Validate frame-capture permissions
- [ ] **B12.05** Discover available AMD encoder
- [ ] **B12.06** Bound output frame latency
- [ ] **B12.07** Authenticate remote sessions
- [ ] **B12.08** Constrain network exposure
- [ ] **B12.09** Route input to correct display
- [ ] **B12.10** Handle multi-monitor sessions
- [ ] **B12.11** Handle resize and DPI
- [ ] **B12.12** Recover from encoder loss
- [ ] **B12.13** Release capture surfaces on exit
- [ ] **B12.14** Package redistribution dependencies
- [ ] **B12.15** Certify actual Sunshine video and input

## Kicker batch 13 — DAP LSP and debugger

Source anchor(s): `src/debugger; src/lsp`.

- [ ] **B13.01** Discover debugger executable
- [ ] **B13.02** Set source breakpoints
- [ ] **B13.03** Step into function
- [ ] **B13.04** Step over statements
- [ ] **B13.05** Step out of frame
- [ ] **B13.06** Inspect stack and variables
- [ ] **B13.07** Pause continue and stop
- [ ] **B13.08** Reap orphan debuggees
- [ ] **B13.09** Discover LSP server
- [ ] **B13.10** Initialize document capabilities
- [ ] **B13.11** Publish diagnostics and fixes
- [ ] **B13.12** Support completion and hover
- [ ] **B13.13** Navigate definition and references
- [ ] **B13.14** Validate Unicode document positions
- [ ] **B13.15** Certify editor debugger language tooling

## Kicker batch 14 — Terminal browser workspace

Source anchor(s): `src/terminal; src/browser; src/git`.

- [ ] **B14.01** Launch terminal with correct cwd
- [ ] **B14.02** Propagate environment variables
- [ ] **B14.03** Stream stdout and stderr
- [ ] **B14.04** Propagate child exit status
- [ ] **B14.05** Cancel process tree
- [ ] **B14.06** Handle UTF-8 terminal bytes
- [ ] **B14.07** Resize and restore terminal
- [ ] **B14.08** Navigate HTTPS URLs safely
- [ ] **B14.09** Expose browser DOM title and body
- [ ] **B14.10** Constrain cross-origin script bridge
- [ ] **B14.11** Cancel background web navigation
- [ ] **B14.12** Verify workspace file watcher
- [ ] **B14.13** Verify Git diff and status
- [ ] **B14.14** Run editor terminal browser together
- [ ] **B14.15** Certify integrated workspace workflows

## Kicker batch 15 — Local API streaming

Source anchor(s): `src/deep2/Deep2APIServer.hpp`.

- [ ] **B15.01** Bind local server lifecycle
- [ ] **B15.02** Report actual backend health
- [ ] **B15.03** List real available models
- [ ] **B15.04** Load and unload requested model
- [ ] **B15.05** Validate JSON input limits
- [ ] **B15.06** Map templates and tokenizer
- [ ] **B15.07** Stream SSE token events
- [ ] **B15.08** Send correct final stream terminator
- [ ] **B15.09** Handle client disconnect
- [ ] **B15.10** Cancel ongoing GPU generation
- [ ] **B15.11** Isolate concurrent API sessions
- [ ] **B15.12** Report real TPS and VRAM
- [ ] **B15.13** Authenticate nonloopback access
- [ ] **B15.14** Test third-party clients
- [ ] **B15.15** Certify streaming API compatibility

## Kicker batch 16 — Security and provenance

Source anchor(s): `src/config; src/platform`.

- [ ] **B16.01** Inventory privileged tool entrypoints
- [ ] **B16.02** Sandbox file workspace operations
- [ ] **B16.03** Restrict shell command invocation
- [ ] **B16.04** Validate network service exposure
- [ ] **B16.05** Version saved settings schema
- [ ] **B16.06** Reject invalid model and GPU paths
- [ ] **B16.07** Audit package encryption implementation
- [ ] **B16.08** Verify nonce and tag handling
- [ ] **B16.09** Test corrupted ciphertext rejection
- [ ] **B16.10** Eliminate hardcoded credentials
- [ ] **B16.11** Audit native assembly boundaries
- [ ] **B16.12** Inventory third-party licenses
- [ ] **B16.13** Validate signed artifact provenance
- [ ] **B16.14** Run hostile package negative tests
- [ ] **B16.15** Publish reproducible security audit

## Kicker batch 17 — Memory storage performance

Source anchor(s): `src/deep2/ResidencyManager.cpp`.

- [ ] **B17.01** Measure cold model load
- [ ] **B17.02** Measure warm package load
- [ ] **B17.03** Record CPU reference prefill TPS
- [ ] **B17.04** Record native Vulkan prefill TPS
- [ ] **B17.05** Record sustained decode TPS
- [ ] **B17.06** Track peak physical RAM
- [ ] **B17.07** Track each GPU VRAM
- [ ] **B17.08** Track buffer allocations per token
- [ ] **B17.09** Measure cache hits and evictions
- [ ] **B17.10** Verify mapped view alignment
- [ ] **B17.11** Bound asynchronous prefetch concurrency
- [ ] **B17.12** Avoid failing external SSD paths
- [ ] **B17.13** Test internal NVMe model placement
- [ ] **B17.14** Compare benchmark to reference runtime
- [ ] **B17.15** Publish trace-backed performance report

## Kicker batch 18 — Native toolchain compatibility

Source anchor(s): `src/asm; src/masm; src/native_link`.

- [ ] **B18.01** Compile native Win32 Release
- [ ] **B18.02** Compile MASM x64 modules
- [ ] **B18.03** Enumerate unresolved external symbols
- [ ] **B18.04** Remove reachable fake success stubs
- [ ] **B18.05** Verify C++17 contract targets
- [ ] **B18.06** Verify C++20 exceptions where used
- [ ] **B18.07** Run portable Linux test build
- [ ] **B18.08** Verify ABI and calling conventions
- [ ] **B18.09** Validate AMD Vulkan loader discovery
- [ ] **B18.10** Audit optional dependency packaging
- [ ] **B18.11** Test CLI and GUI entrypoints
- [ ] **B18.12** Test build paths with spaces
- [ ] **B18.13** Test Unicode installation paths
- [ ] **B18.14** Compile from a clean checkout
- [ ] **B18.15** Publish compiler and binary SHA inventory

## Kicker batch 19 — Packaging installer updating

Source anchor(s): `tools/release`.

- [ ] **B19.01** Freeze manifest schema and version
- [ ] **B19.02** Inventory shipping executables
- [ ] **B19.03** Inventory DLL dependencies
- [ ] **B19.04** Build portable archive
- [ ] **B19.05** Create native installer
- [ ] **B19.06** Verify installer artifact hashes
- [ ] **B19.07** Sign release when key available
- [ ] **B19.08** Test fresh user launch
- [ ] **B19.09** Test custom model directory
- [ ] **B19.10** Reject invalid update payload
- [ ] **B19.11** Implement rollback on failed update
- [ ] **B19.12** Test uninstall and data retention
- [ ] **B19.13** Publish supported feature limitations
- [ ] **B19.14** Publish third-party notices
- [ ] **B19.15** Block unverified public promotion

## Kicker batch 20 — Full IDE final acceptance

Source anchor(s): `src/deep2; src/ide_window.cpp`.

- [ ] **B20.01** Fix source SHA for acceptance
- [ ] **B20.02** Verify package-only reconstruction
- [ ] **B20.03** Verify native numerical parity
- [ ] **B20.04** Verify Beaconism concurrent lifetimes
- [ ] **B20.05** Verify ROM and emulator execution
- [ ] **B20.06** Remove reachable runtime placeholders
- [ ] **B20.07** Verify UTF-8 editor sessions
- [ ] **B20.08** Verify DAP and terminal workflows
- [ ] **B20.09** Verify browser and workspace flows
- [ ] **B20.10** Verify agent and provider integration
- [ ] **B20.11** Verify Sunshine and ScreenPilot inference
- [ ] **B20.12** Run device-loss and cancellation tests
- [ ] **B20.13** Run multi-agent 24-hour endurance
- [ ] **B20.14** Freeze install and distribution evidence
- [ ] **B20.15** Publish certificate only after all gates pass

## Whole-product release gate

Native Windows/portable builds, complete CTest, no live no-op stubs or unresolved externals, scalar-vs-Vulkan numerical parity, package-only model load, bounded host/VRAM occupancy, full GUI launch and session recovery, authenticated agents/providers, DAP/LSP/terminal/browser, Sunshine/ScreenPilot real inference, ROM/emulator functional execution, and provenance-bound installable binaries must all PASS. Explicitly report unsupported subsystems if not achieved. Never use this checklist as a certification receipt.
