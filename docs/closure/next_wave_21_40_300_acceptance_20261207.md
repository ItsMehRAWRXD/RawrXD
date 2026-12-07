# RawrXD — next-wave batches 21–40: 300 evidence-gated targets

**Source:** user-provided December 7 closure-generation list. **Pinned proposal base:** `c8f81b4298c8954919024d21aea6fc8dc974b023`. This file is a **new wave namespace**, not a replacement for the canonical [31-batch / 465-target ledger](./31_batch_465_target_ledger_20261207.md) or the [20-batch priority subset](./20_batch_300_target_priority_execution_20261207.md).

## Counting and certification law

- 10 primary batches (21–30) + 10 kicker batches (31–40); **15 tasks per batch = 300 proposed checkpoints**.
- `NW21-01` through `NW40-15` are globally distinct IDs for this continuation. They do **not** imply new unique features relative to the 465-target master ledger. Reconcile and de-duplicate IDs before calculating a total.
- All tasks begin unchecked: `SOURCE_COMMITTED`, `CI_TEST_PASS`, `WIN_NATIVE_PASS`, `AMD_HARDWARE_PASS` and `PRODUCT_CERTIFIED` are separate evidence states.
- A task may only be checked after the relevant real executable path passes on a **frozen source SHA** with validated artifact hash and raw test/hardware logs. Merely drafting code, merging a PR or producing synthetic fixtures is not certification.
- Work in a non-force-pushed isolated branch; inspect every concurrent PR's base/head SHAs and changed-file overlaps before integrating. Preserve newer work.
- Track specific proof in the [36-system definition of done](./36_subsystem_backend_definition_of_done_20261207.md) and [48-obligation Beaconism matrix](./complete_ide_subsystem_and_backend_exit_matrix_20261207.md).

## Three priority checkpoints for each principal ledger (3/15 scheduling, not 3/15 complete)

| Ledger | First | Second | Third |
| --- | --- | --- | --- |
| REAPSELF | NW23-08 entropy-state parity | NW23-10 decoded-byte parity | NW32-13 package-only model boot |
| Deep2 | NW24-01 token-0 reference/native parity | NW24-02 token-1 parity | NW24-15 tolerance-bound certificate |
| Beaconism | NW22-01 close admission before drain | NW25-07 failed-admission rollback | NW25-15 aggregate-accounting equality |
| Original architecture | NW26-08 verify actual PE architecture | NW27-13 decode-site hybrid witness | NW27-15 architecture certificate |
| Expanded IDE | NW26-11 observe real native window | NW28-14 AI edit execution | NW28-15 AI → edit → compile → debug E2E |
| Production release | NW30-03 source SHA required | NW30-14 immutable manifest | NW40-15 production release authority |

## Current open-PR overlap audit (GitHub snapshot, 2026-12-07)

This is a **read-only changed-path intersection inventory**, not an assertion that the patches can merge or pass CI. Paths were inspected from open pull-request file lists. It must be recomputed when the target branch moves.

- **#151 ↔ #155:** `src/deep2/ReapSelfContainedCodec.hpp` — preserve the newer decoder and selectively transplant only missing changes.
- **#151 ↔ #172:** `src/deep2/ArchCertAuthority.hpp` — reconcile architecture witnesses before applying older source.
- **#160 ↔ #172:** `src/deep2/ReapTensorBounds.hpp`, `tests/reap_tensor_bounds_test.cpp` — rebase or drop duplicate bounds fixes.
- **#166 ↔ #177:** `scripts/gui_acceptance.ps1`, `scripts/test_gui_acceptance_gate.ps1`, `src/deep2/BeaconismResidency.h`, `tests/closure_wave/beaconism_completion_regression.cpp` — integrated descendant must win only after diff-level audit.
- **#179:** no direct changed-path intersections with the examined PRs #151/#155/#160/#164/#165/#166/#169/#172/#173/#175/#177. This **does not** establish CI success, runtime independence or safety from new incoming commits.

**Required merge protocol:** freeze each PR's head SHA, fetch the live integration base, compare the merge base and all changed paths, distinguish upstream-equivalent changes from unique work, merge/rebase without force-pushing, then rerun acceptance on the final integrated SHA.

## Primary 10 batches — 150 targets

### Batch 21 — Merge serialization (primary, 15)

- [ ] **NW21-01** Inventory every open closure PR.
- [ ] **NW21-02** Record each PR base SHA.
- [ ] **NW21-03** Record head SHA.
- [ ] **NW21-04** Compute changed-file intersections.
- [ ] **NW21-05** Compute Deep2 intersections.
- [ ] **NW21-06** Compute Beaconism intersections.
- [ ] **NW21-07** Compute REAPSELF intersections.
- [ ] **NW21-08** Compute launcher intersections.
- [ ] **NW21-09** Identify already-upstream changes.
- [ ] **NW21-10** Drop duplicate work.
- [ ] **NW21-11** Rebase/reconcile #172.
- [ ] **NW21-12** Integrate #173 diagnostics.
- [ ] **NW21-13** Reconcile #165/#166 Beaconism changes.
- [ ] **NW21-14** Reconcile #164 launcher.
- [ ] **NW21-15** Freeze new integration SHA.

### Batch 22 — Beaconism shutdown (primary, 15)

- [ ] **NW22-01** Close admission before drain.
- [ ] **NW22-02** Reject new AcquireAsync during final shutdown.
- [ ] **NW22-03** Drain outstanding acquires.
- [ ] **NW22-04** Drain outstanding prefetch.
- [ ] **NW22-05** release outstanding promises.
- [ ] **NW22-06** guarantee worker termination.
- [ ] **NW22-07** prevent resurrection after destruction.
- [ ] **NW22-08** epoch invalidate old workers.
- [ ] **NW22-09** reset reopening semantics.
- [ ] **NW22-10** blocked shutdown semantics.
- [ ] **NW22-11** active lease shutdown.
- [ ] **NW22-12** cancellation during shutdown.
- [ ] **NW22-13** unload during shutdown.
- [ ] **NW22-14** 1,000 shutdown cycles.
- [ ] **NW22-15** zero leaked workers/leases.

### Batch 23 — REAPSELF entropy GPU (primary, 15)

- [ ] **NW23-01** Compile shader from current source.
- [ ] **NW23-02** `glslc` mandatory.
- [ ] **NW23-03** verify SPIR-V hash.
- [ ] **NW23-04** verify descriptor ABI.
- [ ] **NW23-05** verify push constants.
- [ ] **NW23-06** completion status GPU write.
- [ ] **NW23-07** completion status CPU read.
- [ ] **NW23-08** entropy state parity.
- [ ] **NW23-09** Fenwick state parity.
- [ ] **NW23-10** decoded-byte parity.
- [ ] **NW23-11** malformed-stream failure parity.
- [ ] **NW23-12** multi-block parity.
- [ ] **NW23-13** asynchronous decode.
- [ ] **NW23-14** zero CPU correctness fallback certification mode.
- [ ] **NW23-15** R9700 physical entropy certificate.

### Batch 24 — Deep2 numerical parity (primary, 15)

- [ ] **NW24-01** token-0 logits.
- [ ] **NW24-02** token-1 logits.
- [ ] **NW24-03** 32-token logits.
- [ ] **NW24-04** prefill hidden state.
- [ ] **NW24-05** decode hidden state.
- [ ] **NW24-06** attention.
- [ ] **NW24-07** GQA.
- [ ] **NW24-08** KV.
- [ ] **NW24-09** FFN.
- [ ] **NW24-10** MoE router.
- [ ] **NW24-11** recurrent/SSM.
- [ ] **NW24-12** final normalization.
- [ ] **NW24-13** output projection.
- [ ] **NW24-14** argmax sequence.
- [ ] **NW24-15** tolerance-bound certificate.

### Batch 25 — Beaconism aggregate retirement (primary, 15)

- [ ] **NW25-01** aggregate RAM retirement.
- [ ] **NW25-02** aggregate VRAM retirement.
- [ ] **NW25-03** per-device retirement.
- [ ] **NW25-04** shared residency.
- [ ] **NW25-05** refcount retirement.
- [ ] **NW25-06** pinned residency.
- [ ] **NW25-07** failed admission rollback.
- [ ] **NW25-08** idle retirement.
- [ ] **NW25-09** partial retirement.
- [ ] **NW25-10** model unload retirement.
- [ ] **NW25-11** device-loss retirement.
- [ ] **NW25-12** quarantine retirement.
- [ ] **NW25-13** counter overflow.
- [ ] **NW25-14** counter underflow.
- [ ] **NW25-15** baseline-accounting equality after torture.

### Batch 26 — Original launcher final restoration (primary, 15)

- [ ] **NW26-01** canonical STARTUP entry.
- [ ] **NW26-02** historical batch launcher.
- [ ] **NW26-03** historical PowerShell launcher.
- [ ] **NW26-04** canonical CMD launcher.
- [ ] **NW26-05** Release-specific selection.
- [ ] **NW26-06** reject stale Debug candidate.
- [ ] **NW26-07** reject wrong architecture.
- [ ] **NW26-08** verify actual PE.
- [ ] **NW26-09** actual child process.
- [ ] **NW26-10** actual RawrXD binary hash.
- [ ] **NW26-11** native window.
- [ ] **NW26-12** clean window close.
- [ ] **NW26-13** child exit propagation.
- [ ] **NW26-14** clean installation launch.
- [ ] **NW26-15** launcher certified.

### Batch 27 — Hybrid architecture (primary, 15)

- [ ] **NW27-01** attention witness.
- [ ] **NW27-02** recurrent witness.
- [ ] **NW27-03** finite recurrent state.
- [ ] **NW27-04** nonempty recurrent state.
- [ ] **NW27-05** SSM witness source.
- [ ] **NW27-06** hybrid architecture routing.
- [ ] **NW27-07** attention-only architecture.
- [ ] **NW27-08** recurrent-only architecture.
- [ ] **NW27-09** hybrid architecture.
- [ ] **NW27-10** invalid witness rejection.
- [ ] **NW27-11** stale witness rejection.
- [ ] **NW27-12** model-switch witness reset.
- [ ] **NW27-13** decode-site witness propagation.
- [ ] **NW27-14** representative hybrid model.
- [ ] **NW27-15** architecture certificate.

### Batch 28 — Expanded IDE functional pass (primary, 15)

- [ ] **NW28-01** editor.
- [ ] **NW28-02** project explorer.
- [ ] **NW28-03** terminal.
- [ ] **NW28-04** build.
- [ ] **NW28-05** diagnostics.
- [ ] **NW28-06** DAP launch.
- [ ] **NW28-07** breakpoint.
- [ ] **NW28-08** pause.
- [ ] **NW28-09** step.
- [ ] **NW28-10** continue.
- [ ] **NW28-11** variables.
- [ ] **NW28-12** browser.
- [ ] **NW28-13** AI chat.
- [ ] **NW28-14** AI edit.
- [ ] **NW28-15** AI → edit → compile → debug E2E.

### Batch 29 — AMD dual-GPU (primary, 15)

- [ ] **NW29-01** enumerate R9700.
- [ ] **NW29-02** enumerate 7800 XT.
- [ ] **NW29-03** persistent device IDs.
- [ ] **NW29-04** independent inference R9700.
- [ ] **NW29-05** independent inference 7800.
- [ ] **NW29-06** layer split.
- [ ] **NW29-07** tensor placement.
- [ ] **NW29-08** cross-device synchronization.
- [ ] **NW29-09** shared model lifecycle.
- [ ] **NW29-10** VRAM pressure R9700.
- [ ] **NW29-11** VRAM pressure 7800.
- [ ] **NW29-12** device loss R9700.
- [ ] **NW29-13** device loss 7800.
- [ ] **NW29-14** fallback/recovery.
- [ ] **NW29-15** sustained dual-GPU generation.

### Batch 30 — Evidence authority (primary, 15)

- [ ] **NW30-01** enumerate all master targets.
- [ ] **NW30-02** unique target IDs.
- [ ] **NW30-03** source SHA required.
- [ ] **NW30-04** binary SHA required.
- [ ] **NW30-05** test receipt required.
- [ ] **NW30-06** hardware identity where applicable.
- [ ] **NW30-07** reject stale receipts.
- [ ] **NW30-08** reject mixed SHAs.
- [ ] **NW30-09** reject duplicate evidence.
- [ ] **NW30-10** reject missing artifacts.
- [ ] **NW30-11** reject malformed evidence.
- [ ] **NW30-12** distinguish source/test/hardware certification.
- [ ] **NW30-13** CI validator.
- [ ] **NW30-14** immutable release manifest.
- [ ] **NW30-15** no production promotion until required count is green.


## Kicker 10 batches — 150 targets

### Batch 31 — Beaconism prediction (kicker, 15)

- [ ] **NW31-01** cold prediction.
- [ ] **NW31-02** warm prediction.
- [ ] **NW31-03** sequence prediction.
- [ ] **NW31-04** package reset.
- [ ] **NW31-05** model reset.
- [ ] **NW31-06** session reset.
- [ ] **NW31-07** user-requested memoryless reset.
- [ ] **NW31-08** no cross-package contamination.
- [ ] **NW31-09** no cross-model contamination.
- [ ] **NW31-10** bounded predictor RAM.
- [ ] **NW31-11** prediction invalidation.
- [ ] **NW31-12** eviction interaction.
- [ ] **NW31-13** multi-GPU prediction.
- [ ] **NW31-14** prediction telemetry.
- [ ] **NW31-15** accuracy/performance acceptance.

### Batch 32 — REAPSELF reconstruction (kicker, 15)

- [ ] **NW32-01** package header.
- [ ] **NW32-02** tensor directory.
- [ ] **NW32-03** metadata.
- [ ] **NW32-04** quantization metadata.
- [ ] **NW32-05** dictionary references.
- [ ] **NW32-06** entropy payload.
- [ ] **NW32-07** tensor order.
- [ ] **NW32-08** tensor dimensions.
- [ ] **NW32-09** tensor byte counts.
- [ ] **NW32-10** tokenizer assets.
- [ ] **NW32-11** architecture metadata.
- [ ] **NW32-12** reconstruction determinism.
- [ ] **NW32-13** package-only model boot.
- [ ] **NW32-14** coherent generation.
- [ ] **NW32-15** byte/semantic certificate.

### Batch 33 — Deep2 SSM/Mamba (kicker, 15)

- [ ] **NW33-01** input projection.
- [ ] **NW33-02** causal depthwise conv1d.
- [ ] **NW33-03** state update.
- [ ] **NW33-04** gating.
- [ ] **NW33-05** output projection.
- [ ] **NW33-06** CPU reference.
- [ ] **NW33-07** Vulkan conv kernel.
- [ ] **NW33-08** Vulkan state kernel.
- [ ] **NW33-09** multi-token state.
- [ ] **NW33-10** state reset.
- [ ] **NW33-11** cancellation.
- [ ] **NW33-12** model reload.
- [ ] **NW33-13** long sequence.
- [ ] **NW33-14** CPU/GPU parity.
- [ ] **NW33-15** remove SSM CPU fallback from certified mode.

### Batch 34 — Deep2 MoE (kicker, 15)

- [ ] **NW34-01** router logits.
- [ ] **NW34-02** top-K.
- [ ] **NW34-03** expert indices.
- [ ] **NW34-04** expert weights.
- [ ] **NW34-05** expert residency.
- [ ] **NW34-06** expert GEMV.
- [ ] **NW34-07** aggregation.
- [ ] **NW34-08** CPU parity.
- [ ] **NW34-09** R9700.
- [ ] **NW34-10** 7800 XT.
- [ ] **NW34-11** dual-GPU experts.
- [ ] **NW34-12** device-loss handling.
- [ ] **NW34-13** MXFP4 expert execution.
- [ ] **NW34-14** sustained MoE generation.
- [ ] **NW34-15** remove unsafe-default Vulkan disablement for certified hardware.

### Batch 35 — Residency zero-copy (kicker, 15)

- [ ] **NW35-01** entropy decode lease.
- [ ] **NW35-02** device-resident lease.
- [ ] **NW35-03** tensor name binding.
- [ ] **NW35-04** lifetime token.
- [ ] **NW35-05** kernel consumer.
- [ ] **NW35-06** GEMV adapter.
- [ ] **NW35-07** attention consumer.
- [ ] **NW35-08** FFN consumer.
- [ ] **NW35-09** MoE consumer.
- [ ] **NW35-10** recurrent consumer.
- [ ] **NW35-11** no host bounce.
- [ ] **NW35-12** no duplicate upload.
- [ ] **NW35-13** cancellation-safe lease.
- [ ] **NW35-14** retirement-safe lease.
- [ ] **NW35-15** profiler proof.

### Batch 36 — IDE debugger (kicker, 15)

- [ ] **NW36-01** debugger thread ownership.
- [ ] **NW36-02** attach ownership.
- [ ] **NW36-03** event loop.
- [ ] **NW36-04** breakpoint.
- [ ] **NW36-05** pause.
- [ ] **NW36-06** resume.
- [ ] **NW36-07** step-in.
- [ ] **NW36-08** step-over.
- [ ] **NW36-09** step-out.
- [ ] **NW36-10** stack.
- [ ] **NW36-11** variables.
- [ ] **NW36-12** evaluate.
- [ ] **NW36-13** failed-launch recovery.
- [ ] **NW36-14** detach.
- [ ] **NW36-15** 100-session regression.

### Batch 37 — Agent/backend (kicker, 15)

- [ ] **NW37-01** provider registry.
- [ ] **NW37-02** local model.
- [ ] **NW37-03** remote provider.
- [ ] **NW37-04** authentication.
- [ ] **NW37-05** SSE.
- [ ] **NW37-06** cancellation.
- [ ] **NW37-07** context management.
- [ ] **NW37-08** tool schema.
- [ ] **NW37-09** terminal tool.
- [ ] **NW37-10** filesystem tool.
- [ ] **NW37-11** build tool.
- [ ] **NW37-12** debugger tool.
- [ ] **NW37-13** browser tool.
- [ ] **NW37-14** autonomous loop.
- [ ] **NW37-15** 100-task reliability test.

### Batch 38 — IDE production shell (kicker, 15)

- [ ] **NW38-01** workspace lifecycle.
- [ ] **NW38-02** settings.
- [ ] **NW38-03** theme.
- [ ] **NW38-04** DPI.
- [ ] **NW38-05** multi-monitor.
- [ ] **NW38-06** dock persistence.
- [ ] **NW38-07** crash restore.
- [ ] **NW38-08** unsaved file recovery.
- [ ] **NW38-09** large file.
- [ ] **NW38-10** UTF-8.
- [ ] **NW38-11** invalid encoding.
- [ ] **NW38-12** drag/drop.
- [ ] **NW38-13** command palette.
- [ ] **NW38-14** keyboard routing.
- [ ] **NW38-15** clean user-profile test.

### Batch 39 — Performance and soak (kicker, 15)

- [ ] **NW39-01** cold model load.
- [ ] **NW39-02** warm model load.
- [ ] **NW39-03** prefill TPS.
- [ ] **NW39-04** decode TPS.
- [ ] **NW39-05** first-token latency.
- [ ] **NW39-06** 128 tokens.
- [ ] **NW39-07** 512 tokens.
- [ ] **NW39-08** 1K tokens.
- [ ] **NW39-09** long context.
- [ ] **NW39-10** six concurrent agents.
- [ ] **NW39-11** repeated cancellation.
- [ ] **NW39-12** repeated model swap.
- [ ] **NW39-13** RAM high-water.
- [ ] **NW39-14** VRAM high-water.
- [ ] **NW39-15** overnight soak.

### Batch 40 — Production RC (kicker, 15)

- [ ] **NW40-01** freeze commit.
- [ ] **NW40-02** clean clone.
- [ ] **NW40-03** initialize submodules.
- [ ] **NW40-04** configure.
- [ ] **NW40-05** Release build.
- [ ] **NW40-06** full CTest.
- [ ] **NW40-07** REAPSELF certificate.
- [ ] **NW40-08** Deep2 certificate.
- [ ] **NW40-09** Beaconism certificate.
- [ ] **NW40-10** AMD certificate.
- [ ] **NW40-11** original architecture certificate.
- [ ] **NW40-12** expanded IDE certificate.
- [ ] **NW40-13** agent/backend certificate.
- [ ] **NW40-14** installer/distribution certificate.
- [ ] **NW40-15** production release authority.

## Cross-wave release dependencies

1. Integrate or explicitly supersede conflicting closure PRs without dropping valid changes; freeze one SHA only after a conflict audit.
2. Execute original Win32 launcher against real PE and observe actual child process/window; do not mark launcher certification from path-resolution fixtures.
3. Prove every certified Deep2 operator has CPU/reference parity, including hybrid SSM, MoE, GPU entropy, tensor residency and dual-GPU synchronization.
4. Prove Beaconism physical RAM/VRAM accounting, cancellation, no stale leases and device-loss recovery on Radeon AI PRO R9700 + RX 7800 XT.
5. Demonstrate package-only REAPSELF model startup and semantic quality with original GGUF absent, not merely byte-readable packages.
6. Complete full editor + terminal + debugger + browser + agent functional workflow, ScreenPilot vision and verified Sunshine implementation if these are advertised as shipping.
7. Release only after clean Windows build, CTest, installer/upgrade/uninstall, source-bound receipts and independent acceptance.

**Uncertified by this document:** 300/300 execution, Deep2 parity, hardware pressure, GUI E2E, and production release. This document itself performs no tests.
