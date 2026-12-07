# RawrXD — six production-closure ledgers, at least 3/15 each

Branch: `codex/reap-batch3-beaconism`  |  PR: https://github.com/ItsMehRAWRXD/RawrXD/pull/135

**Legend:** `SOURCE_COMMITTED` means code was published to GitHub, NOT that it built or passed an acceptance test. `PENDING` means the planned outcome was not implemented here. All 90 rows remain `ACCEPTANCE_NOT_VERIFIED` until executable evidence exists. No fabricated certification.

## Acceptance controls

- Source changes are incremental and must still be rebased/merged against the concurrently advancing `codex/reap-production-closure` branch with conflict review.
- Regression source: `tests/reap_selfcontained_codec_test.cpp`, `tests/deep2_multi_gpu_plan_invariants.cpp`, `tests/elastic_device_range_ownership_test.cpp`, `tests/arch_cert_authority_gate_test.cpp`, `tests/release_integrity_fixture_test.ps1`.
- CMake registers native Deep2/architecture tests and the PowerShell release fixtures when the host is available; CTest/build results have not been observed for this branch.
- IDE edits require Windows/MSVC and real file-system acceptance, not a Linux-only compilation claim.
- Production release must not treat source edits, placeholder CI logs, or an unsigned manifest as certification. The release workflow now requires same-commit CI evidence and CTest, produces a draft release, and refuses echo-only staging/production deployment (`31467c60`, `16d934d7`). Real deployment remains P14 PENDING.

## REAPSELF — 3 source-committed / 15 targets

| ID | Production implementation / acceptance target | Status | Receipt |
|---|---|---|---|
| RS01 | Deduplicate physical GPU-lease retirement on rollback | SOURCE_COMMITTED | `9cab6e26` |
| RS02 | Retire a lease returned by a failing device decoder | SOURCE_COMMITTED | `9cab6e26` |
| RS03 | Reject duplicate successful batch/serial/mixed GPU lease IDs | SOURCE_COMMITTED | `9cab6e26, 9b9f0e86` |
| RS04 | Run package-only byte-exact GGUF reconstruction across representative models | PENDING | — |
| RS05 | Validate non-overlapping logical block coverage for all codecs | PENDING | — |
| RS06 | Validate entropy GPU bit-exact decode parity against CPU | PENDING | — |
| RS07 | Complete zero-copy GPU lease handoff with expiry/fence ownership | PENDING | — |
| RS08 | Prove dictionary-reference depth and bounds rejection | PENDING | — |
| RS09 | Check model-shard identity and integrity across reloads | PENDING | — |
| RS10 | Cap scratch and decoding allocations under pressure | PENDING | — |
| RS11 | Prove cancellation releases every pending GPU ticket | PENDING | — |
| RS12 | Confirm model remains coherent after expert pruning | PENDING | — |
| RS13 | Measure REAPSELF streaming decode latency and TPS | PENDING | — |
| RS14 | Run concurrent range-acquisition stress | PENDING | — |
| RS15 | Issue independent source-equivalence certification receipt | PENDING | — |

## DEEP2 — 3 source-committed / 15 targets

| ID | Production implementation / acceptance target | Status | Receipt |
|---|---|---|---|
| D01 | Cap planned GPU slot count to actual model layer count | SOURCE_COMMITTED | `0d577a79` |
| D02 | Enforce exact contiguous layer partitions with checked VRAM estimates | SOURCE_COMMITTED | `0d577a79` |
| D03 | Reject invalid layer/device lookups instead of silently choosing GPU0 | SOURCE_COMMITTED | `0d577a79` |
| D04 | Verify full-vector GPU/CPU numerical parity | PENDING | — |
| D05 | Certify multi-token prefill and decode parity | PENDING | — |
| D06 | Wire and test true Vulkan gated attention | PENDING | — |
| D07 | Finish Vulkan SSM causal convolution and state update | PENDING | — |
| D08 | Stabilize native Vulkan MoE across both AMD GPUs | PENDING | — |
| D09 | Close Q4_K large-output GEMV accumulation divergence | PENDING | — |
| D10 | Unify CPU/GPU KV-cache residency and fences | PENDING | — |
| D11 | Cancel all in-flight operations on device loss | PENDING | — |
| D12 | Harden multimodel request-scoped memoryless inference | PENDING | — |
| D13 | Prove dual-GPU transfer, overlap, and accounting | PENDING | — |
| D14 | Sustain inference under bounded RAM/VRAM load | PENDING | — |
| D15 | Publish Deep2 runtime certification receipt | PENDING | — |

## BEACONISM — 3 source-committed / 15 targets

| ID | Production implementation / acceptance target | Status | Receipt |
|---|---|---|---|
| B01 | Validate planned GPU IDs and reject changes while borrowed/in-flight | SOURCE_COMMITTED | `6dc871db` |
| B02 | Synchronize placement queries against the residency registry | SOURCE_COMMITTED | `58b41f5f` |
| B03 | Require actual resident storage for compute-ready results | SOURCE_COMMITTED | `f99b4c3a` |
| B04 | Make every CPU pointer borrow explicit or lease-bound | PENDING | — |
| B05 | Consolidate residency ownership across TensorResidencyCache and Elastic | PENDING | — |
| B06 | Validate memory admission across multiple devices | PENDING | — |
| B07 | Prove correct dynamic-cap adjustment under concurrency | PENDING | — |
| B08 | Complete GPU fence-aware eviction transitions | PENDING | — |
| B09 | Reject detached native leases on backend swap | PENDING | — |
| B10 | Implement device-loss quarantine and retry policy | PENDING | — |
| B11 | Validate async prefetch prioritization and backpressure | PENDING | — |
| B12 | Prove KV-cache and MoE expert leases persist correctly | PENDING | — |
| B13 | Reconcile every reserved and released byte | PENDING | — |
| B14 | Run 24-hour fault-injection and race stress | PENDING | — |
| B15 | Issue residency ownership/pressure acceptance receipt | PENDING | — |

## ORIGINAL_ARCH — 3 source-committed / 15 targets

| ID | Production implementation / acceptance target | Status | Receipt |
|---|---|---|---|
| A01 | Classify only recognized architecture-family prefixes | SOURCE_COMMITTED | `e23a0da3` |
| A02 | Require independent forward-entry witness for attention certification | SOURCE_COMMITTED | `e23a0da3` |
| A03 | Require recurrent-state completion for hybrid architecture seal | SOURCE_COMMITTED | `e23a0da3` |
| A04 | Derive GQA versus MHA from validated head geometry | PENDING | — |
| A05 | Prove MLA rope/softmax/KV architecture witness | PENDING | — |
| A06 | Certify sliding-window attention sinks and masking | PENDING | — |
| A07 | Certify hybrid convolution+state transition | PENDING | — |
| A08 | Validate all model-specific tensor dimensions | PENDING | — |
| A09 | Reject unsupported architecture metadata | PENDING | — |
| A10 | Prove dense-vs-MoE expert routing semantics | PENDING | — |
| A11 | Prove original tokenizer and chat template fidelity | PENDING | — |
| A12 | Check output shape and finite logits per architecture | PENDING | — |
| A13 | Prevent cross-run witness reuse via scoped identity | PENDING | — |
| A14 | Run architecture matrix with negative controls | PENDING | — |
| A15 | Publish independent architecture execution seal | PENDING | — |

## EXPANDED_IDE — 3 source-committed / 15 targets

| ID | Production implementation / acceptance target | Status | Receipt |
|---|---|---|---|
| I01 | Keep recent-file history within the selected IDE user-data profile | SOURCE_COMMITTED | `16e35ed7` |
| I02 | Reject oversized file reads that cannot fit signed streamsize | SOURCE_COMMITTED | `eb1c53e1` |
| I03 | Use unique exclusive temp files and flushed writes for atomic saves | SOURCE_COMMITTED | `0703d382` |
| I04 | Prove UTF-8, UTF-16, BOM and binary editor fidelity | PENDING | — |
| I05 | Test concurrent saves and external editor changes | PENDING | — |
| I06 | Complete real functional ScreenPilot vision inference | PENDING | — |
| I07 | Complete DAP step/breakpoint/state invariants | PENDING | — |
| I08 | Complete extension-host process isolation | PENDING | — |
| I09 | Verify terminal process exit/kill lifecycle | PENDING | — |
| I10 | Verify safe agent tool execution and cancellation | PENDING | — |
| I11 | Complete language-server diagnostics and symbol navigation | PENDING | — |
| I12 | Complete Git worktree and branch management UI | PENDING | — |
| I13 | Verify Sunshine subsystem functional integration | PENDING | — |
| I14 | Run IDE end-to-end acceptance on clean Windows installs | PENDING | — |
| I15 | Produce Cursor/VS Code feature-parity evidence ledger | PENDING | — |

## PRODUCTION_RELEASE — 4 source-committed / 15 targets

| ID | Production implementation / acceptance target | Status | Receipt |
|---|---|---|---|
| P01 | Remove F:-specific paths from release-integrity defaults | SOURCE_COMMITTED | `7ccf5fdd` |
| P02 | Fail closed on empty/malformed artifacts and SHA-unpinned receipts | SOURCE_COMMITTED | `7ccf5fdd` |
| P03 | Reject incomplete portable installations and build-tree smoke shortcuts | SOURCE_COMMITTED | `3f733696` |
| P04 | Make CI block release when required build/test jobs have not passed | SOURCE_COMMITTED | `31467c60` |
| P05 | Generate hash-pinned release manifest from the actual package | PENDING | — |
| P06 | Attach same-run acceptance receipts to the release artifact | PENDING | — |
| P07 | Verify executable, shaders, model registries and dependencies | PENDING | — |
| P08 | Run release candidate on clean Windows x64 | PENDING | — |
| P09 | Resolve Windows x86 and ARM64 portability or limit target claims | PENDING | — |
| P10 | Run complete CTest acceptance suite | PENDING | — |
| P11 | Prove all REAPSELF and Deep2 numerical certification gates | PENDING | — |
| P12 | Run pressure/fault soak tests on AMD GPUs | PENDING | — |
| P13 | Build and independently validate SBOM and hashes | PENDING | — |
| P14 | Implement real (not echo-only) staging/production deployment | PENDING | — |
| P15 | Publish reproducible signed release with audited final receipt | PENDING | — |

## Aggregate

| Ledger | Source-committed | Pending | Executable-certified |
|---|---:|---:|---:|
| REAPSELF | 3 | 12 | 0 verified here |
| DEEP2 | 3 | 12 | 0 verified here |
| BEACONISM | 3 | 12 | 0 verified here |
| ORIGINAL_ARCH | 3 | 12 | 0 verified here |
| EXPANDED_IDE | 3 | 12 | 0 verified here |
| PRODUCTION_RELEASE | 4 | 11 | 0 verified here |
| **Total** | **19** | **71** | **0 verified here** |

**Next mandatory hinge:** obtain a build/CTest run on the feature branch, review the independently advancing base, and validate device runtime parity. Do not promote PR draft or release tags before those gates return real passing evidence.
