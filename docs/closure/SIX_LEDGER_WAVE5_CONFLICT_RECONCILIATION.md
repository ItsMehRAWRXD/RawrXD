# RawrXD source closure — Wave 5 + concurrent GitHub conflict reconciliation

**Branch:** `codex/six-ledger-wave3-launcher-deep2-20261207` · **Draft PR:** https://github.com/ItsMehRAWRXD/RawrXD/pull/151

**Do not equate source commits with successful acceptance.** There are three newly committed source changes per ledger below. None is a claim that GPU entropy parity, full Deep2 vector parity, a deployed release, or the full IDE passed. The older 90-item milestone ledger remains separate.

## Six ledgers × three newly source-committed implementation fixes

| Ledger | ID | Implemented fix | Evidence |
|---|---|---|---|
| REAPSELF | RS-W5-1 | GPU batch lease cleanup avoids allocation after device leases have been returned | `e54d205a` |
| REAPSELF | RS-W5-2 | GPU entropy parity failures report first differing byte and encoded-input fingerprint | `222a0cfa` |
| REAPSELF | RS-W5-3 | Closed or zero-length device range acquisition refuses false successful lease | `afbc8ba3` |
| DEEP2 | D-W5-1 | Persist original per-layer memory-admission estimate in GPU plan | `64249e27, da1d59f1` |
| DEEP2 | D-W5-2 | Cost-weighted cut rejects N>2 devices, hybrids and malformed partitions | `2eed8bae` |
| DEEP2 | D-W5-3 | Cost-weighted cut gates actual 75% VRAM budget and validates force overrides | `90a68afa, 7abf5c2a` |
| BEACONISM | B-W5-1 | Retire generation pins atomically with eviction/placement and outside-lock callbacks | `b7e9b8b8` |
| BEACONISM | B-W5-2 | Hot-state wait rejects terminal/missing device backing and wakes on shutdown | `cc167d5d` |
| BEACONISM | B-W5-3 | Memory-pressure eviction respects policy and all active pins, including stale-generation counters | `3793d558` |
| ORIGINAL_ARCH | A-W5-1 | Thread-local certification witnesses prevent cross-request proof leakage | `4c4121f5` |
| ORIGINAL_ARCH | A-W5-2 | Fresh forward entry cannot inherit prior attention/recurrent results | `1ced5d9e` |
| ORIGINAL_ARCH | A-W5-3 | Nonfinite attention latches unsafe status for the request | `3220ef54` |
| EXPANDED_IDE | I-W5-1 | Canonical CMD delegates to default GUI resolver instead of obsolete crashfix directory | `d1285f29` |
| EXPANDED_IDE | I-W5-2 | Recent files are bounded, profile-scoped and atomically persisted | `351ac287` |
| EXPANDED_IDE | I-W5-3 | Unicode diagnostic tracing is opt-in and profile-scoped, removing hardcoded F: paths | `3f64edc3` |
| PRODUCTION_RELEASE | P-W5-1 | Package only a real native IDE plus required runtime assets, not smoke-test executables | `f3b83885` |
| PRODUCTION_RELEASE | P-W5-2 | Write SHA-256 hashes for every staged package file; verify nonempty archive | `769fa640` |
| PRODUCTION_RELEASE | P-W5-3 | Remove fabricated staging/prod reports and deployment-success records | `70b4020d` |

**Result:** 18 additional source fixes across the six ledgers; **0 new end-to-end acceptance certifications**. Three-workstream evidence is source review plus authored regression tests, not passing hardware receipts.

### Controlling acceptance blockers (remain open)

- **REAPSELF:** GPU entropy 566/566 exact CPU comparison and independent package-only coherence still blocked
- **DEEP2:** Q4_K full-vocabulary numerical parity, SSM GPU conv and AMD MoE device loss remain blocked
- **BEACONISM:** Single authoritative owner across TensorResidencyCache and Elastic still unproven
- **ORIGINAL_ARCH:** Independent per-architecture matrix and real runtime executions still unverified
- **EXPANDED_IDE:** Original launcher GUI on Windows, agent, extension, ScreenPilot/Sunshine remain unverified
- **PRODUCTION_RELEASE:** Real deployment, signed provenance, platform matrix and complete CTest are not verified

## Regression code / CI wiring

- `tests/deep2_multi_gpu_plan_invariants.cpp`: 2-GPU cost cut, malformed N-GPU plan, VRAM overbudget re-cut; compiled with `src/deep2/Deep2MultiGpu_CostCut.cpp` in both CMake and standalone CI.
- `tests/arch_cert_authority_gate_test.cpp`: per-thread witness separation, fresh-forward isolation and sticky NaN/Inf failure.
- `tests/reap_selfcontained_codec_test.cpp`: zero-byte device lease rejection; original production branch's independent 2,000-block byte parity test retained in conflict resolution.
- `tests/beaconism_placement_smoke.cpp`: cold/host-warm Hot-wait refusal and shutdown; pin/lifetime tests retained.
- `tests/launcher_original_compat_smoke.ps1`: default canonical CMD and prior BAT/PS wrappers selected without hardcoded obsolete build tree.
- `scripts/release_integrity.ps1`: combine production's manifest-size/TOCTOU protections with SHA-pinned acceptance receipts, unsafe path refusal and no false certification.

## Concurrent-write conflict resolution policy

1. Keep the newer production branch's `STARTUP.ps1`, `Launch-RawrXD.ps1`, `Launch_RawrXD_IDE.bat` and `Launch-RawrXD-Canonical.cmd` when they implement equivalent launcher fallback. Never replace merged restoration with an older full-file rewrite.
2. Three-way merge REAPSELF source and its test file against the original common ancestor; their old-line edit intervals do not overlap, so both sets of changes are retained.
3. Preserve production's mandatory manifest guards and validate SHA-pinned dynamic receipts in release integrity. Do not declare `CERTIFIED` on file-hash evidence alone.
4. Reconcile changes into a two-parent commit based on the latest inspected production tree; confirm GitHub PR mergeability and the exact branch head before accepting closure.

## Kicker — three additional batches, 15 milestones each

These **45 numbered targets are PENDING**, distinct from the previously planned 46–90 items. They do not represent new commits in this wave.

### Batch 7 (#91–105) — Phase 0 numerical/ownership/launcher closure

| ID | Implementation and acceptance finisher | Status |
|---|---|---|
| 91 | Trace GPU entropy decoding against independent CPU bytes for every encoded record | PENDING |
| 92 | Capture 566-block GPU parity corpus identity and fail class histogram | PENDING |
| 93 | Repair GPU range/Fenwick decoder divergence with deterministic bounds | PENDING |
| 94 | Prove exact 566/566 CPU/GPU parity on AMD hardware | PENDING |
| 95 | Capture scalar Q4_K lm_head logits for complete vocabulary | PENDING |
| 96 | Fix quantized GPU reduction and accumulation error at lm_head | PENDING |
| 97 | Prove full-vocabulary scalar/GPU vector agreement under tolerance | PENDING |
| 98 | Prove coherent N-token generation against CPU token sequence | PENDING |
| 99 | Select one authoritative RAM/VRAM residency owner | PENDING |
| 100 | Remove or subordinate duplicate TensorResidencyCache/Elastic ownership | PENDING |
| 101 | Prove generation pins survive concurrent mapping and eviction | PENDING |
| 102 | Reconcile RAM/VRAM/native device budget accounting | PENDING |
| 103 | Run native GUI launcher from clean Windows checkout | PENDING |
| 104 | Resolve launcher/runtime unresolved externals under Release build | PENDING |
| 105 | Reconcile PR with concurrently updated production base without code loss | PENDING |

### Batch 8 (#106–120) — Complete native runtime and IDE surfaces

| ID | Implementation and acceptance finisher | Status |
|---|---|---|
| 106 | Implement Vulkan SSM depthwise causal convolution | PENDING |
| 107 | Certify gated-attention GPU kernel parity | PENDING |
| 108 | Eliminate AMD Vulkan MoE device loss with a reproducible harness | PENDING |
| 109 | Prove per-GPU fence/lease retirement after asynchronous dispatch | PENDING |
| 110 | Unify KV-cache, MoE expert and staging tensor residency | PENDING |
| 111 | Prove memoryless package-only forward without GGUF backing | PENDING |
| 112 | Use package SHA identity for cache/decoder leases | PENDING |
| 113 | Complete ScreenPilot vision-guided inference and action safety | PENDING |
| 114 | Prove Sunshine engine native integrated roundtrip | PENDING |
| 115 | Validate real VSIX extension host isolation | PENDING |
| 116 | Complete LSP symbols, diagnostics and rename reliability | PENDING |
| 117 | Verify DAP stepping, breakpoint relocation and stop lifecycle | PENDING |
| 118 | Validate agent tool permissions, cancellation and audit logs | PENDING |
| 119 | Prove terminal ConPTY process trees and exit status | PENDING |
| 120 | Complete native Git worktree and conflict UI flows | PENDING |

### Batch 9 (#121–135) — Independent production acceptance and release

| ID | Implementation and acceptance finisher | Status |
|---|---|---|
| 121 | Build reproducibly from a fresh checkout without developer drive paths | PENDING |
| 122 | Pass Windows MSVC x64 Release with no unresolved externals | PENDING |
| 123 | Validate Vulkan shader compilation on shipping AMD driver | PENDING |
| 124 | Pass supported Clang builds on declared platforms | PENDING |
| 125 | Pass supported GCC builds on declared platforms | PENDING |
| 126 | Run full required CTest manifest with zero skipped blocking gates | PENDING |
| 127 | Run Wave 5 standalone Deep2/architecture and Windows launcher smoke | PENDING |
| 128 | Verify REAPSELF original→package→exact reconstruction across representative models | PENDING |
| 129 | Prove Deep2 sustained full-vector numerical/generation parity | PENDING |
| 130 | Run simultaneous R9700 and RX 7800 XT ownership checks | PENDING |
| 131 | Run RAM/VRAM pressure, cancellation and device-loss fault harness | PENDING |
| 132 | Produce signed SBOM and reproducible artifact provenance | PENDING |
| 133 | Audit third-party code, model licenses and redistributable IP | PENDING |
| 134 | Install/update/rollback on a clean Windows machine | PENDING |
| 135 | Obtain independent release certification and user acceptance receipt | PENDING |

## Evidentiary rule

Every PASS requires: source commit + executable command + model/fixture SHA-256 + hardware and toolchain identities + complete output and error metrics + independent reproduction. **Zero hardware-parity or launch PASS claims in the absence of run receipts.**
