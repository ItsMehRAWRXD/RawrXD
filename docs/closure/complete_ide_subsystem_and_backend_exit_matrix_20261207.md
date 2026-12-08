# RawrXD — complete subsystem and non-subsystem backend exit matrix

**Live branch audit:** `codex/reap-production-closure` on 2026-12-07. The repository tree contained ~41,000 entries, including imported archives, generated files and extracted projects. A filename inventory is *not* proof an implementation is reachable from the shipping GUI; entries described as unverified require actual build graph inspection.

## Beaconism: complete subsystem checklist (48 independent obligations)

### Ownership & IDs

- [ ] **BEA-01** Bind reservations to model/package content identity
- [ ] **BEA-02** Distinguish record identity from immutable source identity
- [ ] **BEA-03** Use monotonic nonzero generation tokens
- [ ] **BEA-04** Reject all stale and duplicate acknowledgments

### Acquisition

- [ ] **BEA-05** Coalesce identical concurrent acquisitions
- [ ] **BEA-06** Cap in-flight worker count and queue size
- [ ] **BEA-07** Return a real lease, not an observation-only presence token
- [ ] **BEA-08** Protect reference count overflow

### Retention

- [ ] **BEA-09** Keep pinned CPU/GPU tensors resident
- [ ] **BEA-10** Prevent in-flight dispatch eviction
- [ ] **BEA-11** Preserve old-generation buffers until fences complete
- [ ] **BEA-12** Evict only physically retired idle allocations

### Memory budgets

- [ ] **BEA-13** Account RAM mapping alignment and padding
- [ ] **BEA-14** Account VRAM allocations and auxiliary buffers
- [ ] **BEA-15** Account external tensor reservations and cache buffers
- [ ] **BEA-16** Enforce caps before allocation; fail rather than overcommit

### Memoryless

- [ ] **BEA-17** Do not persist per-token access history
- [ ] **BEA-18** Keep host-only reconstruction on host
- [ ] **BEA-19** Bound scratch, decoded data, and output ownership separately
- [ ] **BEA-20** Prove no stale residency after package close

### Predictive scheduling

- [ ] **BEA-21** Make predictor honor real sequential transition evidence
- [ ] **BEA-22** Cap package trace and per-block history
- [ ] **BEA-23** Prevent speculative admission from evicting mandatory work
- [ ] **BEA-24** Discard model-specific predictions on unload

### Cancellation & shutdown

- [ ] **BEA-25** Propagate request cancellation to GPU and decoder tickets
- [ ] **BEA-26** Join manager-owned async tasks before destruction
- [ ] **BEA-27** Avoid waiting for worker futures while holding worker locks
- [ ] **BEA-28** Release source owners after callbacks and leases drain

### Concurrency & callbacks

- [ ] **BEA-29** Move external callbacks outside internal mutexes
- [ ] **BEA-30** Prove callback reentrancy into residency manager
- [ ] **BEA-31** Avoid lock-order inversion with package reader and GPU backend
- [ ] **BEA-32** Stress multiple agents acquiring same tensor

### Multi-GPU

- [ ] **BEA-33** Bind allocation identity to exact physical device
- [ ] **BEA-34** Reject quarantined device allocations
- [ ] **BEA-35** Verify split-layer ownership and cross-device synchronization
- [ ] **BEA-36** Recover only after all device-specific allocations retire

### Device loss

- [ ] **BEA-37** Mark affected GPU unavailable without corrupting other sessions
- [ ] **BEA-38** Propagate failed fence/command-buffer completion
- [ ] **BEA-39** Release/quarantine stale GPU handles
- [ ] **BEA-40** Retry or fail explicitly without fabricated GPU success

### Integrity & recovery

- [ ] **BEA-41** Revalidate reconstruction source and per-block checksum
- [ ] **BEA-42** Preserve data on failed admission
- [ ] **BEA-43** Test corrupted package, disk cache, and tensor mappings
- [ ] **BEA-44** Maintain accounting invariants after every error

### Acceptance & evidence

- [ ] **BEA-45** Run concurrent leases/cancellation/device-loss stress
- [ ] **BEA-46** Measure process RAM and both GPU VRAM high-water marks
- [ ] **BEA-47** Run memoryless model inference for sustained token counts
- [ ] **BEA-48** Publish source-bound test, perf, and GPU hardware receipts

**Beaconism certification gate:** source SHA + concurrency/pin/cancellation tests + physical RAM/VRAM instrumentation + R9700 and RX7800XT quarantine and recovery run + no-stale-lease soak. None is inferred from declaring a method or adding a unit test.

## All other active product, subsystem, backend and release surfaces

| Component | Verified source anchors / discovery status | Required exit gate |
|---|---|---|
| REAP legacy physical packing | `REAP_R01_R27_LEDGER.md; src/deep2` | physical 16GiB artifacts, expert selection, readable GGUF metadata, independent checksums, and reduced-model semantic quality |
| REAPSELF canonical codec | `src/deep2/ReapSelfContainedCodec.hpp` | all encoded formats byte exact, package-only run, bounded memoryless decode, corruption rejection |
| Entropy GPU decoder | `src/deep2/shaders; src/deep2/vulkan_compute.cpp` | every compressed entropy block matches CPU oracle; no silent fallback in GPU acceptance |
| REAP-ROM / ROM metadata | `tools/deep2_rom_manifest.cpp` | source-independent ROM loader, source SHA/version, real forward execution |
| Universal emulator | `tools/deep2_rom_manifest.cpp; archive code separate` | identify active native emulator execution, executable test ISA, deterministic RAM/registers/traps |
| Repetition degeneration reversing / REAP-RD | `requires active source ownership discovery` | define reversible metadata and prove exact reconstruction rather than asserted compression percentages |
| REAP-UNC / behavior steering | `src/deep2/Deep2BehaviorSteering.hpp` | define opt-in modes, verify policy transparency and model compatibility, isolate tests |
| GGUF / native model loader | `src/gguf; src/model_loader` | shard discovery, tensor validation, quantization mappings, no source shims |
| Deep2 engine forward | `src/deep2/Deep2Engine.cpp; Deep2Engine_GpuForward.cpp` | per-layer CPU/native logits, complete required operations, controlled fallback |
| Deep2 numerical parity & capture | `src/deep2/NativeLogitCapture.hpp; NativeLogitParity.hpp` | same-token frame comparison, first-divergent operator, model/source-bound evidence |
| Native Vulkan backend | `src/deep2/vulkan_compute.cpp; gpu; shaders` | real Vulkan submits, descriptor bounds, synchronization, device residency, scalar parity |
| SSM / Mamba | `src/deep2/Deep2Engine_GpuForward.cpp` | BLOCKED: code currently returns false after input GEMV; implement conv1d, recurrence, norm, output |
| Native MoE router and experts | `src/deep2/Deep2MoeRouter.hpp; Deep2Engine_GpuForward.cpp` | real safe router/expert dispatch and retained output, no AMD device loss |
| GQA / gated / MLA attention | `src/deep2/Deep2GQAAttentionRepair.hpp; mla` | complete score/mask/rotation kernels, KV parity, deterministic CPU oracle |
| KV cache & context | `src/deep2/IKVCacheBackend.hpp; Deep2GenerationState.hpp` | correct prefill/decode transitions, request isolation, cancellation and long context |
| CPU reference backend | `src/cpu_inference_engine.cpp; src/ggml-cpu` | scalar correctness, endian/quantization verification, repeatable baselines |
| Q4_K, Q6_K, MXFP4 precision | `src/deep2/vulkan_compute_adapter_fused.cpp` | lm_head and expert GEMV parity at realistic dimensions |
| Beaconism prediction & reservation | `src/deep2/BeaconismResidency.h` | full 48-item closure section above and real GPU driver acceptance |
| ResidencyManager OS mappings | `src/deep2/ResidencyManager.cpp; ResidencyManager.hpp` | alignment, source owner lifetime, async coalescing, no lease use-after-free |
| Elastic/virtual residency | `src/deep2/ElasticResidencyManager.cpp; ModelFit.hpp` | accurate demand and admission, actual backing ownership, no double counting |
| Out-of-core tensor runtime | `src/deep2/OutOfCoreRuntime.cpp` | file-backed tensor execution, transactional patches, aggregate RAM and immutable replay |
| Dual GPU layer planning | `src/deep2/Deep2MultiGpuLayerPlan.cpp; MultiGPU` | R9700 / RX7800XT binding, synchronized transfer, device-specific failure recovery |
| Backend provider routing | `src/agentic/BackendRouter.cpp; BackendRegistry.hpp` | Deep2/Colibri/Ollama discovery, correct model selection, no phantom backend |
| Deep2 API/inference gateway | `src/deep2/Deep2InferenceService.cpp; Deep2APIServer.hpp` | truthful model listing, authenticated sessions, SSE, bounded concurrency |
| Agentic execution and tools | `src/agentic; src/agentic_engine.cpp` | authorized tools, reliable stderr/exit, cancellation, no unsupported autonomous success |
| MCP / plugin tools | `src/mcp; src/plugins` | schema and permissions validation, stable tool results, isolation and recovery |
| Win32 native editor | `src/ide_window.cpp; src/win32app` | UTF-8 open/save, dirty tabs, session restore, clean GUI launch |
| Other IDE frontend variants | `src/full_agentic_ide; src/gui; src/ide` | select one shipping owner, remove duplicate/stub launch targets, E2E pass |
| Language server and autocomplete | `src/LanguageServerIntegration.cpp; src/lsp` | UTF-16 positions, diagnostics, completion, cancellation, restart |
| DAP debugger | `src/debug; src/debugger` | launch/attach, breakpoint/step/stack, process cleanup |
| Integrated terminal | `src/terminal; src/terminal_pool.cpp` | cwd, stdout/stderr, exit codes, cancellation, no zombies |
| Browser and web view | `src/browser; src/win32app` | HTTPS, DOM title/body, origin isolation, lifecycle disposal |
| ScreenPilot transport | `src/win32app/ScreenPilotCapture.cpp; ScreenPilotLoopback.cpp` | real frame capture, correct geometry, permissions, clean stop |
| ScreenPilot vision inference | `src/win32app/ScreenPilotModelHub.cpp` | real vision model and see-reason-act success, not just transport smoke |
| Sunshine engine | `only ref_sunshine*.png identified by filename in recursive tree` | BLOCKED ON DISCOVERY: identify live source/build/runtime entrypoint; then capture/encode/input/network E2E |
| TTS synthesis | `src/tts/TtsEngine.cpp; src/win32app/tts` | native voice synthesis, cancellation, audio ownership, repeated smoke |
| STT / audio input | `tests/stt; active engine path not established` | identify active engine and verify microphone permission, transcription, streaming |
| Workspace, Git and files | `src/git; src/ide; src/gui` | workspace graph, file watch, diff/edit, path safety, large projects |
| Search and indexing | `src/context; src/ast_parser; src/ide` | correct semantic/text indexing, incremental refresh, safe performance |
| Prompt templates and tokenizer | `src/deep2/Deep2PromptTemplate.hpp; Deep2DetokenUtf8.hpp` | plain/Harmony/other template correctness, UTF-8 emission, stop/EOS |
| Configuration and credentials | `src/config; src/platform` | schema/migration, no secrets in releases, safe defaults |
| Package crypto and provenance | `active implementation needs ownership mapping` | verified cipher, nonce/tag, integrity, source and third-party license provenance |
| MASM and custom native link | `src/masm; src/native_link; src/asm` | complete real externals, valid PE/ABI, no archived no-op objects |
| CI and native builds | `.github/workflows; tests/closure_wave` | clean Windows/Linux compiler builds, stable CTest and JUnit, no contradictory receipt |
| Installers and distribution | `tools/release; scripts/release_integrity.ps1` | portable/installer contents, dependencies, fresh-machine run, update/rollback |
| Monitoring and performance | `src/deep2/Deep2Profiler.hpp; src/benchmark` | measured TPS, VRAM, CPU/GPU submits and sustained regression alerts |
| Security/agent permissions | `src/agent_policy.cpp; src/agentic` | tool allowlists, untrusted prompt boundaries, credential and network checks |
| Documentation and supported matrix | `docs; IDE_LAUNCH.md` | repro build, supported formats, known unsupported kernels, configuration examples |
| Production hardware acceptance | `tests/closure_wave; separate real AMD workstation` | run actual dual-AMD-GPU, capture signed/hash-bound raw logs and artifacts |

## Dependency-critical execution order

1. Clean checkout and compile current native C++ closure and Win32 GUI; fix all concrete build errors.
2. Run independent CTest and PowerShell negative controls; preserve JUnit logs and source IDs.
3. Close GPU entropy parity, Q4/Q6/MXFP4 lm_head GEMV, and complete SSM/MoE/gated kernels.
4. Prove correct Beaconism physical ownership and memoryless package decode under concurrency.
5. Integrate actual ROM/emulator paths and eliminate reachable success-reporting stubs.
6. Prove editor Unicode + debugger + LSP + terminal + browser + agents + providers on real Windows.
7. Complete ScreenPilot vision and Sunshine source discovery/executable integration.
8. Run mixed-model, dual-GPU endurance and device-loss recovery.
9. Reproduce installer/dependency/crypto/identity inventory and verify exact source-bound receipts.
10. Promote only when every mandatory gate independently passes.

## Status discipline

No module is considered 100% complete solely because its source file exists. The matrix is a list of **work remaining to prove and/or implement**, not a fabricated execution result. A historical launcher replacement is present but the original artifact has not been reconstructed byte-identically. Vulkan SSM still returns failure after projection in `Deep2Engine_GpuForward.cpp`; real hardware acceptance is outstanding. **PROMOTE=0**.
