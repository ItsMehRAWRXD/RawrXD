# RawrXD — Six-ledger wave 3: Deep2 conflict reconciliation + launcher compatibility

- **Source branch:** `codex/six-ledger-wave3-launcher-deep2-20261207`
- **Base:** `codex/reap-production-closure` (contains merged original launcher/Deep2 conflict fix from PR #149).
- **Related:** PR #135 (earlier unmerged six-ledger batch); PR #149 (merged prior launcher/Deep2 work).
- **Count semantics:** `SOURCE_COMMITTED` means code is on this branch, not that it was compiled, run on AMD GPUs, or independently certified. `PENDING` means unimplemented/uncertified here.
- **Conflict handling:** New branch created from the current integration base; no stale PR #135 source file was force-pushed into the base. All edits were fetched by blob SHA before publication.

## Executable acceptance fixtures authored

- `tests/launcher_original_compat_smoke.ps1`: original GUI batch and STARTUP.ps1 discovery/CLI separation
- `tests/deep2_multi_gpu_plan_invariants.cpp`: real Deep2 contiguous placement and overflow/budget tests
- `tests/beaconism_placement_smoke.cpp`: real Elastic placement, active lease and ready-backing tests
- `tests/arch_cert_authority_gate_test.cpp`: spoofed model metadata, independent forward/recurrent witness, nonfinite output
- `tests/release_integrity_fixture_test.ps1`: valid/tampered artifact, duplicate, traversal, missing receipt and early promotion
- `CMakeLists.txt` registers the above conditionally. Actual CTest execution evidence is still NOT VERIFIED.

## REAPSELF — 3/15 source committed

| ID | Implementation / milestone | Status | Commit |
|---|---|---|---|
| RS01 | Unique GPU lease retirement when range reconstruction aborts | SOURCE_COMMITTED | `fe2a5815` |
| RS02 | Retire decoder-returned positive lease on failure before publication | SOURCE_COMMITTED | `fe2a5815` |
| RS03 | Reject duplicate successful lease IDs on batch/serial/mixed paths | SOURCE_COMMITTED | `fe2a5815` |
| RS04 | Prove device-span coverage for every package codec | PENDING | — |
| RS05 | Reconstruct representative multi-shard model byte-exact | PENDING | — |
| RS06 | Compare GPU entropy output byte-for-byte against CPU | PENDING | — |
| RS07 | Wire zero-copy leases into Deep2 forward consumers | PENDING | — |
| RS08 | Bound scratch allocations under memory pressure | PENDING | — |
| RS09 | Seal package/tensor identity and SHA-256 | PENDING | — |
| RS10 | Prove cancellation releases all asynchronous tickets | PENDING | — |
| RS11 | Recover safely from GPU device loss | PENDING | — |
| RS12 | Test dictionary-chain and payload bounds fuzzing | PENDING | — |
| RS13 | Measure entropy and cold-cache performance | PENDING | — |
| RS14 | Run concurrent multi-reader stress | PENDING | — |
| RS15 | Produce independent REAPSELF runtime parity receipt | PENDING | — |

## DEEP2 — 3/15 source committed

| ID | Implementation / milestone | Status | Commit |
|---|---|---|---|
| D01 | Do not plan more GPU slots than model layers or duplicate adapters | SOURCE_COMMITTED | `97fe4e4a` |
| D02 | Require exact contiguous partitions and checked per-GPU VRAM budget | SOURCE_COMMITTED | `97fe4e4a` |
| D03 | Reject invalid layer/slot lookup instead of implicit GPU0 fallback | SOURCE_COMMITTED | `97fe4e4a` |
| D04 | Fix Q4_K fused output GEMV full-vector divergence | PENDING | — |
| D05 | Implement Vulkan SSM causal convolution | PENDING | — |
| D06 | Implement gated attention GPU path | PENDING | — |
| D07 | Stabilize native Vulkan MoE on AMD adapters | PENDING | — |
| D08 | Validate CPU/GPU KV-cache parity | PENDING | — |
| D09 | Prove async GPU fences and buffer lifetimes | PENDING | — |
| D10 | Validate two-GPU placement/cross-transfer | PENDING | — |
| D11 | Integrate REAPSELF zero-copy consumer | PENDING | — |
| D12 | Eliminate hidden host-side compute on GPU path | PENDING | — |
| D13 | Prove cancellation and request isolation | PENDING | — |
| D14 | Run long-context sustained token decode | PENDING | — |
| D15 | Produce numerical parity and performance receipt | PENDING | — |

## BEACONISM — 3/15 source committed

| ID | Implementation / milestone | Status | Commit |
|---|---|---|---|
| B01 | Validate planned slot and refuse relocation while leased/in-flight | SOURCE_COMMITTED | `0384e06c` |
| B02 | Synchronize placement reads against the residency-owner mutex | SOURCE_COMMITTED | `0384e06c` |
| B03 | Require actual backing allocation for compute-ready state | SOURCE_COMMITTED | `0384e06c` |
| B04 | Single cross-subsystem residency authority | PENDING | — |
| B05 | Lease-bound CPU mapping lifetime | PENDING | — |
| B06 | Exact RAM/VRAM admission and byte reconciliation | PENDING | — |
| B07 | Pin/fence-aware eviction | PENDING | — |
| B08 | Deterministic device-loss quarantine | PENDING | — |
| B09 | Async transfer cancellation propagation | PENDING | — |
| B10 | KV-cache and expert residency ownership | PENDING | — |
| B11 | Multi-adapter placement migration | PENDING | — |
| B12 | Bounded prefetch and backpressure | PENDING | — |
| B13 | Failure-injection recovery cases | PENDING | — |
| B14 | Sustained memory-pressure race testing | PENDING | — |
| B15 | Independent Beaconism ownership receipt | PENDING | — |

## ORIGINAL_ARCH — 3/15 source committed

| ID | Implementation / milestone | Status | Commit |
|---|---|---|---|
| A01 | Reject fabricated/substring-only model architecture identities | SOURCE_COMMITTED | `84a632db` |
| A02 | Require independent forward-entry evidence for attention seal | SOURCE_COMMITTED | `84a632db` |
| A03 | Require recurrent-state witness for hybrid architecture seal | SOURCE_COMMITTED | `84a632db` |
| A04 | Derive GQA/MHA classes from head geometry | PENDING | — |
| A05 | MLA RoPE/softmax/KV validation | PENDING | — |
| A06 | Sliding-window attention mask/sinks | PENDING | — |
| A07 | Hybrid SSM recurrent-state numerical parity | PENDING | — |
| A08 | Model-specific tensor shape validation | PENDING | — |
| A09 | Output finite/shaped logits across architectures | PENDING | — |
| A10 | Tokenizer and prompt-template fidelity | PENDING | — |
| A11 | Expert router architecture semantics | PENDING | — |
| A12 | No cross-run witness inheritance | PENDING | — |
| A13 | Negative controls for unsupported GGUF families | PENDING | — |
| A14 | Architecture matrix on representative models | PENDING | — |
| A15 | Produce independent architecture certification | PENDING | — |

## EXPANDED_IDE — 3/15 source committed

| ID | Implementation / milestone | Status | Commit |
|---|---|---|---|
| I01 | Restore default launcher fallback when build_native is missing | SOURCE_COMMITTED | `9fe423fc` |
| I02 | Restore historical GUI .bat entry through canonical IDE-only resolver | SOURCE_COMMITTED | `950aa0a8` |
| I03 | Keep IDE/CLI executable selection separate and propagate native exit codes | SOURCE_COMMITTED | `9fe423fc` |
| I04 | Windows launcher smoke on actual compiled GUI | PENDING | — |
| I05 | Verify source/BOM and binary file fidelity | PENDING | — |
| I06 | Crash-safe concurrent editor saves | PENDING | — |
| I07 | Real functional ScreenPilot vision inference | PENDING | — |
| I08 | DAP debugger breakpoint/step correctness | PENDING | — |
| I09 | Terminal/ConPTY child-process lifecycle | PENDING | — |
| I10 | LSP symbols and diagnostics parity | PENDING | — |
| I11 | Extension host isolation | PENDING | — |
| I12 | Agent permission/cancellation integration | PENDING | — |
| I13 | Sunshine engine functional integration | PENDING | — |
| I14 | Clean-install Windows editor acceptance | PENDING | — |
| I15 | Cursor/VS Code feature comparison evidence | PENDING | — |

## PRODUCTION_RELEASE — 3/15 source committed

| ID | Implementation / milestone | Status | Commit |
|---|---|---|---|
| P01 | Portable SHA-bound artifact/receipt manifest validation and path hardening | SOURCE_COMMITTED | `99405de7` |
| P02 | Gate release packaging on same-commit CI and nonempty CTest | SOURCE_COMMITTED | `edce4d7e` |
| P03 | Publish draft only and refuse echo-only staging/production success | SOURCE_COMMITTED | `edce4d7e, f0d1c557` |
| P04 | Generate final manifest automatically from packaged files | PENDING | — |
| P05 | Attach same-run SHA-pinned acceptance receipts | PENDING | — |
| P06 | Run all newly registered CTest fixtures | PENDING | — |
| P07 | Verify MSVC x64 Release build | PENDING | — |
| P08 | Validate ARM64/x86 or remove unsupported claims | PENDING | — |
| P09 | Validate self-contained model package installation | PENDING | — |
| P10 | Verify native exe and shader/runtime dependencies | PENDING | — |
| P11 | Prove independent CPU/GPU numerical parity | PENDING | — |
| P12 | Prove dual-GPU failure/pressure stress | PENDING | — |
| P13 | Generate signed SBOM/provenance statement | PENDING | — |
| P14 | Real configured deployment and rollback | PENDING | — |
| P15 | Release reproducible signed certification artifact | PENDING | — |

## Kicker — three additional batches of fifteen targets (all PENDING)

These are next-wave cross-subsystem checkpoints. They overlap the six ledgers' themes; they are **not** 45 additional certified implementations.

### Batch 4 — #46–60: Integrate REAPSELF, Deep2 and Beaconism

Package loader; single ownership; RAM budget; VRAM budget; GPU entropy zero-copy; tensor identity; descriptor lifetimes; KV residency; MoE prefetch; MoE eviction; dual-GPU placement; cancellation; device-loss recovery; memoryless inference; cross-subsystem telemetry

**Status:** PENDING; no target is counted PASS from roadmap text alone.

### Batch 5 — #61–75: Hardening and correctness

Tensor arithmetic; file integrity; bounds; OOM; races; lease lifetime; lock hierarchy; GPU barriers; errors; fallback accounting; cancellation; atomic publish; crash recovery; config validation; determinism

**Status:** PENDING; no target is counted PASS from roadmap text alone.

### Batch 6 — #76–90: Final production release acceptance

Source closure; unresolved externals; CMake closure; GCC; Clang; MSVC Release; complete CTest; byte-exact REAPSELF; GPU entropy parity; Deep2 full-vector parity; AMD dual-GPU; pressure stress; sustained inference; clean installation; independently reproduced certificate

**Status:** PENDING; no target is counted PASS from roadmap text alone.

## Wave 4 source continuation — three additional code fixes per ledger

**Count semantics:** these are 18 newly committed *implementation fixes*, not 18 more certified 15-item milestone closures. The original 90 milestone statuses above remain unchanged until their acceptance requirements are fully met. Existing unresolved gates such as GPU entropy parity, Q4_K lm_head parity, SSM convolution, single-residency-owner architecture, and complete IDE execution are still open.

| Ledger | New fix 1 | New fix 2 | New fix 3 | Test/acceptance progress |
|---|---|---|---|---|
| REAPSELF | RS-W4-1 Validate exact ordered device-span coverage before assembly (`35fc056d`) | RS-W4-2 Unique retirement of failed GPU assembly inputs (`fd6dd1d7`) | RS-W4-3 Refuse invalid multi-fragment assembled lease alias (`00330fec`) | Device lease and assembly ownership source checks; GPU parity NOT RUN |
| DEEP2 | D-W4-1 Refuse execution counters for unowned layers (`44e80740`) | D-W4-2 Distinguish CPU from completed GPU dispatch evidence (`371ce6d4`) | D-W4-3 Require real per-slot GPU receipts for full GPU-layer coverage (`5980d333`) | Regression `97320b53`; full-vector Q4_K parity still BLOCKED |
| BEACONISM | B-W4-1 Validate active generation, live pin, backing allocation (`b274b267`) | B-W4-2 Preserve active-lease, transfer and policy-pinned Hot mappings (`55e58c69`) | B-W4-3 Avoid recursive mutex deadlock in bulk eviction (`69fc3c9d`) | Regression `24187421`; authoritative owner unification remains PENDING |
| ORIGINAL_ARCH | A-W4-1 Forward-entry ordering required before attention witness (`62137777`) | A-W4-2 Invalid architecture enum rejected (`b30a8fbc`) | A-W4-3 Recurrent witness requires safe started forward (`efe56426`) | Regression `df977515`; model matrix numerical parity PENDING |
| EXPANDED_IDE | I-W4-1 Profile-scoped recent-files history (`cf203cec`) | I-W4-2 Limit file reads to supported streamsize (`8340786e`) | I-W4-3 Exclusive temp-save ownership plus flush/atomic replace (`591b3e03`) | Windows/MSVC and native IDE execution NOT VERIFIED |
| PRODUCTION_RELEASE | P-W4-1 Require real standalone runtime assets and visible CLI help (`6c019a32`) | P-W4-2 Refuse post-deploy verification on failed/no deployment (`2b007528`) | P-W4-3 Remove fabricated test, benchmark and Linux artifact claims (`60933be9`) | Independent release acceptance and real deployment PENDING |

### Controlling Phase 0 blockers retained

1. **B-01:** Designate one authoritative residency owner across REAPSELF/Deep2/Beaconism, reconcile leases and budgets. Current source patches do not prove exclusive ownership.
2. **R-01:** Capture the exact CPU/GPU entropy comparison on the actual corpus and repair per-block divergence. No 566/566 parity receipt exists from this wave.
3. **D-01:** Compare all Q4_K lm_head vocabulary logits against scalar CPU reference and correct GPU reduction. No full-vector numerical parity receipt exists from this wave.
4. **AMD device loss:** Vulkan MoE/SSM must prove safe execution on the user's target adapters before production certification.

### Additional 3 × 15 kicker milestones

**Kicker Batch 4 / #46–60 — integration (15):** package loader, one residency owner, RAM budget, VRAM budget, entropy→GPU zero-copy, stable package identity, descriptor lease, KV residency, expert prefetch, expert eviction, multi-GPU placement, cancellation, device-loss quarantine, memoryless inference, unified telemetry.

**Kicker Batch 5 / #61–75 — correctness (15):** tensor geometry, artifact hashes, package bounds, OOM recovery, data races, generation leases, lock hierarchy, GPU fences, fail-closed errors, fallback accounting, request cancellation, atomic publishing, crash recovery, config validation, reproducibility.

**Kicker Batch 6 / #76–90 — acceptance (15):** source completion, unresolved externals, CMake, GCC, Clang, MSVC Release, full CTest, byte-exact REAPSELF, GPU entropy parity, Deep2 full-vector parity, AMD dual GPU, fault-pressure stress, sustained inference, clean package-only installation, reproducible signed receipt.

**Current source receipts:** 18 source patch units in Wave 3 + 18 source patch units in Wave 4 + 3 additional launcher compatibility fixes = **39 source implementation units** on this PR. These are NOT additive to the 90 major milestone statuses. Executable build, CTest, launcher and AMD GPU parity gates remain **NOT VERIFIED** until run receipts are observed.

### Launcher restoration follow-through — three bonus source repairs

1. `Launch-RawrXD.ps1` (`78b560d3`) passes an explicit build directory only when the caller actually supplied it. Its default no longer disables historical IDE build-root discovery.
2. `Launch-RawrXD-Validated.ps1` (`76e57478`) invokes the actual native GUI launcher instead of merely launching a hardcoded `D:\\rawrxd` watchdog.
3. Optional watchdog (`093459f6`) receives the resolved IDE binary and does not invoke `-StartIDE` to spawn a duplicate GUI. The Windows fixture (`dcacb653`) now probes the original .bat and both PowerShell entrypoints in ResolveOnly mode.

**Launcher status:** SOURCE_RESTORED; Windows native execution and watchdog lifecycle acceptance NOT VERIFIED.

## Aggregate and acceptance status

| Ledger | Source committed | Pending | Verified PASS in this run |
|---|---:|---:|---:|
| REAPSELF | 3 | 12 | 0 |
| DEEP2 | 3 | 12 | 0 |
| BEACONISM | 3 | 12 | 0 |
| ORIGINAL_ARCH | 3 | 12 | 0 |
| EXPANDED_IDE | 3 | 12 | 0 |
| PRODUCTION_RELEASE | 3 | 12 | 0 |
| **Total** | **18** | **72** | **0** |

**Gate still open:** Windows/MSVC build, CTest, full-vector GPU parity, live dual-AMD execution, concurrency/pressure stress, and separate original-launcher execution on Windows. No certification and no production release based solely on commits.
