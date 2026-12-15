# RawrXD — follow-on closure wave, batches 21–40: 300 acceptance actions

**Source:** user's December 7 Batch 21–40 closure generation, preserved in its primary/kicker order and terminology. **Tracking:** [Issue #146](https://github.com/ItsMehRAWRXD/RawrXD/issues/146) · [existing 20×15 priorities](./20_batches_300_targets_20261207.md) · [465-target master](./31_batch_465_target_ledger_20261207.md) · [48-item Beaconism and full backend matrix](./complete_ide_subsystem_and_backend_exit_matrix_20261207.md).

**Counting:** This is an additional *execution wave* of 20 batches × 15 actions = 300 follow-up acceptance actions, **not** proof of 300 completed implementations and **not** an assertion that the master contains 765 unique requirements. Cross-reference overlaps to the canonical 465 before certifying. All boxes remain unchecked pending exact-SHA build, CTest, native/CPU/GPU/window receipts. `PROMOTE=0` until all mandatory independent gates pass. For source fixes cherry-picked from concurrent drafts, keep original drafts open until their remaining requirements are independently resolved.

**Known blockers:** original GUI must actually run, Deep2 needs sustained numerical and hybrid/SSM/MoE parity, Beaconism requires dual-AMD memory/lifetime stress, REAPSELF entropy requires byte-exact GPU decoding, and release authority requires a stable SHA and reproducible complete evidence.

---

# Primary 10 batches

## Batch 21 — Merge serialization

**15 finishers**

- [ ] **N21.01** Inventory every open closure PR.
- [ ] **N21.02** Record each PR base SHA.
- [ ] **N21.03** Record head SHA.
- [ ] **N21.04** Compute changed-file intersections.
- [ ] **N21.05** Compute Deep2 intersections.
- [ ] **N21.06** Compute Beaconism intersections.
- [ ] **N21.07** Compute REAPSELF intersections.
- [ ] **N21.08** Compute launcher intersections.
- [ ] **N21.09** Identify already-upstream changes.
- [ ] **N21.10** Drop duplicate work.
- [ ] **N21.11** Rebase/reconcile #172.
- [ ] **N21.12** Integrate #173 diagnostics.
- [ ] **N21.13** Reconcile #165/#166 Beaconism changes.
- [ ] **N21.14** Reconcile #164 launcher.
- [ ] **N21.15** Freeze new integration SHA.

**Ledger:** Deep2 ≥3, Beaconism ≥3, original arch ≥3, release ≥3.

---

## Batch 22 — Beaconism shutdown

- [ ] **N22.01** Close admission before drain.
- [ ] **N22.02** Reject new AcquireAsync during final shutdown.
- [ ] **N22.03** Drain outstanding acquires.
- [ ] **N22.04** Drain outstanding prefetch.
- [ ] **N22.05** release outstanding promises.
- [ ] **N22.06** guarantee worker termination.
- [ ] **N22.07** prevent resurrection after destruction.
- [ ] **N22.08** epoch invalidate old workers.
- [ ] **N22.09** reset reopening semantics.
- [ ] **N22.10** blocked shutdown semantics.
- [ ] **N22.11** active lease shutdown.
- [ ] **N22.12** cancellation during shutdown.
- [ ] **N22.13** unload during shutdown.
- [ ] **N22.14** 1,000 shutdown cycles.
- [ ] **N22.15** zero leaked workers/leases.

This incorporates the intent of #165 rather than duplicating it.

---

## Batch 23 — REAPSELF entropy GPU

- [ ] **N23.01** Compile shader from current source.
- [ ] **N23.02** `glslc` mandatory.
- [ ] **N23.03** verify SPIR-V hash.
- [ ] **N23.04** verify descriptor ABI.
- [ ] **N23.05** verify push constants.
- [ ] **N23.06** completion status GPU write.
- [ ] **N23.07** completion status CPU read.
- [ ] **N23.08** entropy state parity.
- [ ] **N23.09** Fenwick state parity.
- [ ] **N23.10** decoded-byte parity.
- [ ] **N23.11** malformed-stream failure parity.
- [ ] **N23.12** multi-block parity.
- [ ] **N23.13** asynchronous decode.
- [ ] **N23.14** zero CPU correctness fallback certification mode.
- [ ] **N23.15** R9700 physical entropy certificate.

---

## Batch 24 — Deep2 numerical parity

- [ ] **N24.01** token-0 logits.
- [ ] **N24.02** token-1 logits.
- [ ] **N24.03** 32-token logits.
- [ ] **N24.04** prefill hidden state.
- [ ] **N24.05** decode hidden state.
- [ ] **N24.06** attention.
- [ ] **N24.07** GQA.
- [ ] **N24.08** KV.
- [ ] **N24.09** FFN.
- [ ] **N24.10** MoE router.
- [ ] **N24.11** recurrent/SSM.
- [ ] **N24.12** final normalization.
- [ ] **N24.13** output projection.
- [ ] **N24.14** argmax sequence.
- [ ] **N24.15** tolerance-bound certificate.

PR #174's buffer-overlap protection becomes a prerequisite here rather than being counted again.

---

## Batch 25 — Beaconism aggregate retirement

- [ ] **N25.01** aggregate RAM retirement.
- [ ] **N25.02** aggregate VRAM retirement.
- [ ] **N25.03** per-device retirement.
- [ ] **N25.04** shared residency.
- [ ] **N25.05** refcount retirement.
- [ ] **N25.06** pinned residency.
- [ ] **N25.07** failed admission rollback.
- [ ] **N25.08** idle retirement.
- [ ] **N25.09** partial retirement.
- [ ] **N25.10** model unload retirement.
- [ ] **N25.11** device-loss retirement.
- [ ] **N25.12** quarantine retirement.
- [ ] **N25.13** counter overflow.
- [ ] **N25.14** counter underflow.
- [ ] **N25.15** baseline-accounting equality after torture.

This is the major #166 lane.

---

## Batch 26 — Original launcher final restoration

- [ ] **N26.01** canonical STARTUP entry.
- [ ] **N26.02** historical batch launcher.
- [ ] **N26.03** historical PowerShell launcher.
- [ ] **N26.04** canonical CMD launcher.
- [ ] **N26.05** Release-specific selection.
- [ ] **N26.06** reject stale Debug candidate.
- [ ] **N26.07** reject wrong architecture.
- [ ] **N26.08** verify actual PE.
- [ ] **N26.09** actual child process.
- [ ] **N26.10** actual RawrXD binary hash.
- [ ] **N26.11** native window.
- [ ] **N26.12** clean window close.
- [ ] **N26.13** child exit propagation.
- [ ] **N26.14** clean installation launch.
- [ ] **N26.15** **launcher certified.**

This is where I would finally mark **original launcher restoration COMPLETE**.

---

## Batch 27 — Hybrid architecture

PR #172 exposes an important missing certification condition.

- [ ] **N27.01** attention witness.
- [ ] **N27.02** recurrent witness.
- [ ] **N27.03** finite recurrent state.
- [ ] **N27.04** nonempty recurrent state.
- [ ] **N27.05** SSM witness source.
- [ ] **N27.06** hybrid architecture routing.
- [ ] **N27.07** attention-only architecture.
- [ ] **N27.08** recurrent-only architecture.
- [ ] **N27.09** hybrid architecture.
- [ ] **N27.10** invalid witness rejection.
- [ ] **N27.11** stale witness rejection.
- [ ] **N27.12** model-switch witness reset.
- [ ] **N27.13** decode-site witness propagation.
- [ ] **N27.14** representative hybrid model.
- [ ] **N27.15** architecture certificate.

---

## Batch 28 — Expanded IDE functional pass

- [ ] **N28.01** editor.
- [ ] **N28.02** project explorer.
- [ ] **N28.03** terminal.
- [ ] **N28.04** build.
- [ ] **N28.05** diagnostics.
- [ ] **N28.06** DAP launch.
- [ ] **N28.07** breakpoint.
- [ ] **N28.08** pause.
- [ ] **N28.09** step.
- [ ] **N28.10** continue.
- [ ] **N28.11** variables.
- [ ] **N28.12** browser.
- [ ] **N28.13** AI chat.
- [ ] **N28.14** AI edit.
- [ ] **N28.15** AI → edit → compile → debug E2E.

---

## Batch 29 — AMD dual-GPU

- [ ] **N29.01** enumerate R9700.
- [ ] **N29.02** enumerate 7800 XT.
- [ ] **N29.03** persistent device IDs.
- [ ] **N29.04** independent inference R9700.
- [ ] **N29.05** independent inference 7800.
- [ ] **N29.06** layer split.
- [ ] **N29.07** tensor placement.
- [ ] **N29.08** cross-device synchronization.
- [ ] **N29.09** shared model lifecycle.
- [ ] **N29.10** VRAM pressure R9700.
- [ ] **N29.11** VRAM pressure 7800.
- [ ] **N29.12** device loss R9700.
- [ ] **N29.13** device loss 7800.
- [ ] **N29.14** fallback/recovery.
- [ ] **N29.15** sustained dual-GPU generation.

---

## Batch 30 — Evidence authority

Build on #169.

- [ ] **N30.01** enumerate all master targets.
- [ ] **N30.02** unique target IDs.
- [ ] **N30.03** source SHA required.
- [ ] **N30.04** binary SHA required.
- [ ] **N30.05** test receipt required.
- [ ] **N30.06** hardware identity where applicable.
- [ ] **N30.07** reject stale receipts.
- [ ] **N30.08** reject mixed SHAs.
- [ ] **N30.09** reject duplicate evidence.
- [ ] **N30.10** reject missing artifacts.
- [ ] **N30.11** reject malformed evidence.
- [ ] **N30.12** distinguish source/test/hardware certification.
- [ ] **N30.13** CI validator.
- [ ] **N30.14** immutable release manifest.
- [ ] **N30.15** no production promotion until required count is green.

---

# Kicker 10 batches

## Batch 31 — Beaconism prediction

- [ ] **N31.01** cold prediction.
- [ ] **N31.02** warm prediction.
- [ ] **N31.03** sequence prediction.
- [ ] **N31.04** package reset.
- [ ] **N31.05** model reset.
- [ ] **N31.06** session reset.
- [ ] **N31.07** user-requested memoryless reset.
- [ ] **N31.08** no cross-package contamination.
- [ ] **N31.09** no cross-model contamination.
- [ ] **N31.10** bounded predictor RAM.
- [ ] **N31.11** prediction invalidation.
- [ ] **N31.12** eviction interaction.
- [ ] **N31.13** multi-GPU prediction.
- [ ] **N31.14** prediction telemetry.
- [ ] **N31.15** accuracy/performance acceptance.

---

## Batch 32 — REAPSELF reconstruction

- [ ] **N32.01** package header.
- [ ] **N32.02** tensor directory.
- [ ] **N32.03** metadata.
- [ ] **N32.04** quantization metadata.
- [ ] **N32.05** dictionary references.
- [ ] **N32.06** entropy payload.
- [ ] **N32.07** tensor order.
- [ ] **N32.08** tensor dimensions.
- [ ] **N32.09** tensor byte counts.
- [ ] **N32.10** tokenizer assets.
- [ ] **N32.11** architecture metadata.
- [ ] **N32.12** reconstruction determinism.
- [ ] **N32.13** package-only model boot.
- [ ] **N32.14** coherent generation.
- [ ] **N32.15** byte/semantic certificate.

---

## Batch 33 — Deep2 SSM/Mamba

- [ ] **N33.01** input projection.
- [ ] **N33.02** causal depthwise conv1d.
- [ ] **N33.03** state update.
- [ ] **N33.04** gating.
- [ ] **N33.05** output projection.
- [ ] **N33.06** CPU reference.
- [ ] **N33.07** Vulkan conv kernel.
- [ ] **N33.08** Vulkan state kernel.
- [ ] **N33.09** multi-token state.
- [ ] **N33.10** state reset.
- [ ] **N33.11** cancellation.
- [ ] **N33.12** model reload.
- [ ] **N33.13** long sequence.
- [ ] **N33.14** CPU/GPU parity.
- [ ] **N33.15** remove SSM CPU fallback from certified mode.

---

## Batch 34 — Deep2 MoE

- [ ] **N34.01** router logits.
- [ ] **N34.02** top-K.
- [ ] **N34.03** expert indices.
- [ ] **N34.04** expert weights.
- [ ] **N34.05** expert residency.
- [ ] **N34.06** expert GEMV.
- [ ] **N34.07** aggregation.
- [ ] **N34.08** CPU parity.
- [ ] **N34.09** R9700.
- [ ] **N34.10** 7800 XT.
- [ ] **N34.11** dual-GPU experts.
- [ ] **N34.12** device-loss handling.
- [ ] **N34.13** MXFP4 expert execution.
- [ ] **N34.14** sustained MoE generation.
- [ ] **N34.15** remove unsafe-default Vulkan disablement for certified hardware.

---

## Batch 35 — Residency zero-copy

- [ ] **N35.01** entropy decode lease.
- [ ] **N35.02** device-resident lease.
- [ ] **N35.03** tensor name binding.
- [ ] **N35.04** lifetime token.
- [ ] **N35.05** kernel consumer.
- [ ] **N35.06** GEMV adapter.
- [ ] **N35.07** attention consumer.
- [ ] **N35.08** FFN consumer.
- [ ] **N35.09** MoE consumer.
- [ ] **N35.10** recurrent consumer.
- [ ] **N35.11** no host bounce.
- [ ] **N35.12** no duplicate upload.
- [ ] **N35.13** cancellation-safe lease.
- [ ] **N35.14** retirement-safe lease.
- [ ] **N35.15** profiler proof.

---

## Batch 36 — IDE debugger

- [ ] **N36.01** debugger thread ownership.
- [ ] **N36.02** attach ownership.
- [ ] **N36.03** event loop.
- [ ] **N36.04** breakpoint.
- [ ] **N36.05** pause.
- [ ] **N36.06** resume.
- [ ] **N36.07** step-in.
- [ ] **N36.08** step-over.
- [ ] **N36.09** step-out.
- [ ] **N36.10** stack.
- [ ] **N36.11** variables.
- [ ] **N36.12** evaluate.
- [ ] **N36.13** failed-launch recovery.
- [ ] **N36.14** detach.
- [ ] **N36.15** 100-session regression.

---

## Batch 37 — Agent/backend

- [ ] **N37.01** provider registry.
- [ ] **N37.02** local model.
- [ ] **N37.03** remote provider.
- [ ] **N37.04** authentication.
- [ ] **N37.05** SSE.
- [ ] **N37.06** cancellation.
- [ ] **N37.07** context management.
- [ ] **N37.08** tool schema.
- [ ] **N37.09** terminal tool.
- [ ] **N37.10** filesystem tool.
- [ ] **N37.11** build tool.
- [ ] **N37.12** debugger tool.
- [ ] **N37.13** browser tool.
- [ ] **N37.14** autonomous loop.
- [ ] **N37.15** 100-task reliability test.

---

## Batch 38 — IDE production shell

- [ ] **N38.01** workspace lifecycle.
- [ ] **N38.02** settings.
- [ ] **N38.03** theme.
- [ ] **N38.04** DPI.
- [ ] **N38.05** multi-monitor.
- [ ] **N38.06** dock persistence.
- [ ] **N38.07** crash restore.
- [ ] **N38.08** unsaved file recovery.
- [ ] **N38.09** large file.
- [ ] **N38.10** UTF-8.
- [ ] **N38.11** invalid encoding.
- [ ] **N38.12** drag/drop.
- [ ] **N38.13** command palette.
- [ ] **N38.14** keyboard routing.
- [ ] **N38.15** clean user-profile test.

---

## Batch 39 — Performance and soak

- [ ] **N39.01** cold model load.
- [ ] **N39.02** warm model load.
- [ ] **N39.03** prefill TPS.
- [ ] **N39.04** decode TPS.
- [ ] **N39.05** first-token latency.
- [ ] **N39.06** 128 tokens.
- [ ] **N39.07** 512 tokens.
- [ ] **N39.08** 1K tokens.
- [ ] **N39.09** long context.
- [ ] **N39.10** six concurrent agents.
- [ ] **N39.11** repeated cancellation.
- [ ] **N39.12** repeated model swap.
- [ ] **N39.13** RAM high-water.
- [ ] **N39.14** VRAM high-water.
- [ ] **N39.15** overnight soak.

---

## Batch 40 — Production RC

- [ ] **N40.01** freeze commit.
- [ ] **N40.02** clean clone.
- [ ] **N40.03** initialize submodules.
- [ ] **N40.04** configure.
- [ ] **N40.05** Release build.
- [ ] **N40.06** full CTest.
- [ ] **N40.07** REAPSELF certificate.
- [ ] **N40.08** Deep2 certificate.
- [ ] **N40.09** Beaconism certificate.
- [ ] **N40.10** AMD certificate.
- [ ] **N40.11** original architecture certificate.
- [ ] **N40.12** expanded IDE certificate.
- [ ] **N40.13** agent/backend certificate.
- [ ] **N40.14** installer/distribution certificate.
- [ ] **N40.15** **production release authority.**

---

# Master definition-of-done by subsystem

This is the part I would put into the authoritative ledger so we stop discovering “one more subsystem” late in closure.

| Subsystem | Must be true before COMPLETE |
|---|---|
| **REAP physical reduction** | deterministic reduction/reconstruction; geometry and corruption gates; semantic quality |
| **REAPSELF** | package boots and generates without original GGUF |
| **Entropy codec** | CPU/GPU exact decode; malformed input bounded; zero hidden fallback |
| **Dictionary codec** | cycles/depth/offsets/bounds proven |
| **Package metadata** | canonical, deterministic, validated |
| **Deep2 core** | request lifecycle, scheduling, cancellation, teardown |
| **Deep2 CPU** | authoritative numerical reference |
| **Deep2 Vulkan** | CPU parity on every certified operator |
| **Attention/GQA** | causal/GQA/KV/buffer alias correctness |
| **KV cache** | growth/reset/reuse/cancellation correct |
| **SSM/Mamba** | full GPU recurrent path |
| **MoE** | stable GPU routing + experts |
| **Hybrid architecture** | genuine attention + recurrent witnesses |
| **Beaconism** | residency/prediction/accounting/lifecycle complete |
| **ResidencyManager** | race-free async acquisition/prefetch/shutdown |
| **Memoryless execution** | no unwanted state across sessions/packages |
| **Zero-copy** | package decoder → device lease → kernel |
| **Multi-GPU** | placement/synchronization/failure recovery |
| **Vulkan backend** | shader ABI, barriers, dispatch, device-loss recovery |
| **AMD backend** | R9700 + 7800 XT physically certified |
| **CPU backend** | complete reference/fallback |
| **Model loader** | bounded GGUF/package/model admission |
| **Original architecture** | legacy contracts restored and tested |
| **Launcher** | actual production EXE/window/shutdown |
| **Expanded IDE** | editor/build/debug/browser/AI work together |
| **Editor** | reliable file lifecycle |
| **Terminal** | process/stdout/stderr/exit/cancel |
| **DAP** | genuine native debugger semantics |
| **Browser** | functional embedded navigation/rendering |
| **ScreenPilot/vision** | actual vision inference if shipping/advertising it |
| **Agent runtime** | reliable reasoning/tool execution loop |
| **Provider backend** | discovery/auth/stream/cancel/error handling |
| **Colibri** | discovery/generation/SSE lifecycle |
| **Configuration** | deterministic persisted config |
| **Build/CMake** | clean reproducible build, one source owner |
| **MASM/native** | assembly targets build/link/run correctly |
| **Tests** | every P0 contract has positive + negative regression |
| **CI** | tests actual authoritative paths |
| **Evidence system** | source-bound, artifact-bound, tamper-resistant receipts |
| **Installer/distribution** | clean-machine install/upgrade/uninstall |
| **Production release** | one frozen SHA passes every mandatory ledger |

## Beaconism specifically: final checklist

Beaconism should not be called finished until **all eight** of these are green:

**Residency → Accounting → Prediction → Concurrency → Lifecycle → Multi-GPU → Zero-copy integration → Physical certification.**

The most important remaining Beaconism source work right now is represented by #165/#166: shutdown acquisition closure and aggregate retirement. After those merge, the emphasis should shift almost entirely to **race/stress/physical-memory evidence**, rather than adding more residency abstractions.

## Wave 21–40 acceptance protocol

Every check needs a source commit, linked test, exact-SHA CI result, hardware/Windows receipt where applicable, and independent evidence verification. Only check a target after these proofs are attached to Issue #146 or its linked acceptance artifact. A draft PR, merged source, mock launcher, queued or cancelled CI run cannot close a certification target.
