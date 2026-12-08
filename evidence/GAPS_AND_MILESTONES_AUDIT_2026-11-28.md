# Gaps and Milestones Audit — 2026-11-28

Repository: F:\rawrxd
Branch: integration/combined-2026-11-25
HEAD: 99b0888f56 (2026-11-27 20:49 CDT)
Auditor: Kilo (direct executor, read-only audit)
Certification posture: CERTIFIED=0 RELEASE=HELD PROMOTE=0 PUSHED=0

This audit reconciles the gate ledger, work packages, milestone documents,
and live build/test evidence. It does not promote any gate.

## 1. Verified green (live evidence)

| Item | Evidence |
|---|---|
| Product build | RawrXD-Win32IDE-Native.exe 37,965,824 B (11/27 21:02); deep2_openai_server.exe 2,315,264 B (21:01); deep2_engine_lib; rawrxd_production_hardening |
| Build graph | 2,816 targets, 346 executable targets in build/cmake-preset-ninja-release |
| Prior aux breaks | deep2_context_scaling.exe and deep2_d1_prefill_parity.exe built 11/27 21:00 |
| Test registration | 89 tests, RAWRXD_BUILD_TESTS=ON (Ninja preset) |
| CPU inference | Real coherent tokens, ~7.8 TPS (tinyllama Q4_K_M) |
| GPU inference | Real Vulkan tokens (8 tokens / 2.2 s), output garbled |
| Agent controllers | 9/9, 7/7, 5/5, 5/5, pipeline PASS, production 8/8 |
| LSP parser | 16/16 regression pass |
| Crash filter | Mechanism verified (witness + minidump) |

## 2. Live ctest baseline (this audit)

Command:
  ctest --test-dir build\cmake-preset-ninja-release -C Release --output-on-failure --timeout 60 -j 4

Result: 86/89 passed, 2 skipped, 1 failed, total 24.09 s.

FAILED:
  74 - deep2_multitoken_decode_parity (8.92 s)
    S03_PREFILL_PARITY maxAbs=4.954717159e-01 maxRel=1.273412548e+02 nonFinite=0
    S03_HIDDEN_PARITY first_divergent_pos=0 maxAbs=2.126767397e+00 of 5
    S03_ABORT stage=prefill_parity failures=2 decode=NOT_RUN

SKIPPED:
   7 - deep2_h11_prefill_parity
  73 - deep2_persistent_kv_smoke

## 3. Remaining gaps (severity ranked)

### P0 correctness / certification blockers

1. Batched-prefill numerical divergence. Serial vs batched max abs diff 0.4955,
   hidden-state diff 2.1268, tolerance 1e-3; decode never ran.
   Evidence: ctest #74.
2. GPU Q4_K packed GEMV produces finite but wrong logits/gibberish; CPU reference
   coherent; single-GPU reproduces, so not a dual-GPU handoff bug.
   Evidence: evidence/PERF_AND_GPU_QUALITY.md.
3. G15 throughput blocked: ~7.8 TPS CPU vs 150 TPS gate.
   Evidence: gate_ledger.json:19; PERF_AND_GPU_QUALITY.md.
4. 10/23 architectures fail a single forward; doc-only matrix, no regression test.
   Evidence: DEEP2_NATIVE_FORWARD_MATRIX_23MODELS.md:39.
5. Chat E2E unverified; --chat-smoke previously hung 300 s.
   Evidence: AUDIT_IDE_FULL_2026-11-25.md:47.

### P1 build / test integrity

6. evidence/BUILD_AUDIT_2026-11-28.md is stale: it reports >=2 remaining breaks.
   Both are fixed in the working tree, but the fix is UNCOMMITTED:
   CMakeLists.txt adds src/deep2/moe_timing_graph.cpp to
   deep2_d1_prefill_parity and deep2_context_scaling (2 lines).
7. Full `all` build not re-run to completion after the fix (346 exes).
8. Two tests skipped, not closed (#7, #73).
9. 89 tests for 2,816 targets is shallow; one real numerical failure.
10. Gate ledger stale by 1,105 commits: baseline 4213f56908 (2026-10-13)
    vs HEAD 99b0888f56.

### P2 product completeness

11. GPU quant dispatch gaps: Q8_K no GPU kernel; Q4_1/Q5_1/IQ4_NL shader-only;
    Q6_K forced FP32; MoE router stub. (WORKPACKAGES_2026-11-25.md section 9)
12. Full session restore orphaned: Win32IDE_Session.cpp not linked; duplicate
    symbols block wiring. (Package 7)
13. DAP layer dead: DapService nonexistent, Win32IDE_DAPServer never instantiated.
14. AI completion popup keyword-only: RealTimeCompletionEngine drops model output
    (Qt/benchmark only). (Package 5)
15. Agentic shell blocklist weak: substring blacklist misses ; | > %VAR% &;
    mitigated by job isolation. (deep2_agentic_loop.cpp:6131-6140)
16. HTTP server scaffold: no rate limiting; enterprise layer absent.
    (api_server.cpp:446-518)
17. Hardcoded F:\rawrxd and C:\RawrXD_IDE.log paths, including
    SetCurrentDirectoryA. (main_win32.cpp:17-39,309)
18. Crash acceptance incomplete: no-PDB, EXCEPTION_BREAKPOINT, stack-overflow
    WER, terminating path unverified. (Package 4)
19. Repo hygiene: 5,920 root entries; 2,049 working-tree changes
    (36 modified, 801 untracked, 1,212 deleted); 1,576 root .md,
    352 *COMPLETE*.md.

### P3 documentation / process debt

20. 58-item backlog asserted but never enumerated; no file lists the 58.
    (AUDIT_IDE_FULL_2026-11-25.md:131)
21. Milestone documents unreconciled (section 4).
22. Contradictory "certified" docs: 3 stamped VOID, the rest not. (Package 8)
23. Push withheld: 0 commits pushed; explicit authorization required.

## 4. Milestone inventory

### 4.1 Gate milestones (evidence/gate_ledger.json, baseline 4213f56908)

G01 PASS; G02 PASS; G03 PASS; G04 PASS; G05 PASS (Q2_K/Q3_K, Q4_K bit-identical);
G06 PARTIAL (nemotron_h FAIL); G07 BLOCKED (no 671B GGUF);
G08 PARTIAL (confirmed by ctest #74); G09 OPEN; G10 PARTIAL; G11 OPEN;
G12 OPEN; G13 OPEN; G14 OPEN; G15 BLOCKED (~7.8 TPS); G16 BLOCKED (Qt ABI);
G17 OPEN (mechanism candidate only); G18 OPEN; G19 OPEN; G20 OPEN.

Roadmap phase 1: items 01-05 PASS, item 06 BLOCKED (no V3).

### 4.2 Document milestones

| Document | Claim | Verdict |
|---|---|---|
| MILESTONE_1_COMPLETE.md | Validation framework complete (14 tests) | Unreconciled, 2026-07-15 |
| MILESTONE_2_COMPLETE.md | Golden reference / regression operational | Unreconciled |
| MILESTONE_3_COMPLETE.md | Perf baseline operational | Unreconciled |
| MILESTONE3_INTEGRATION_COMPLETE.md | Integration complete | Contradicts MILESTONE3_EVIDENCE_COLLECTION.md (Evidence Pending) |
| MILESTONE_4_STRESS_TESTING.md | Stress infrastructure | Unreconciled |
| MILESTONE_COMPLETION_SUMMARY.md | 22/22 PASSED, PRODUCTION READY | CONTRADICTED, not stamped VOID |
| 90_DAY_DELIVERABLE_COMPLETE.md | Production-ready, 100% daily-drivable | Unreconciled |
| TOKENIZER_MILESTONE3_COMPLETE.md / 4_PLAN / 5_PLAN | Tokenizer milestones | Unreconciled |
| SWARMV29_BUILD_MILESTONE.md | Swarm build milestone | Unreconciled |
| DAP_INTEGRATION_MILESTONE.md | DAP integration | Superseded by DAP-dead finding |
| docs/SOVEREIGN_COPILOT_BACKLOG.md M0-M6 | Canonical milestone list | No status tracking, last updated 2026-04-02 |
| docs/IDE_MASTER_PROGRESS.md | ~200 items / ~63 done | Stale, last updated 2026-03-20 |

### 4.3 Work packages

P3 LSP regression CLOSED (16/16).
P4 crash fault injection: mechanism only, full matrix open.
P5 completion routing: traced, popup still keyword-only.
P6 build integrity: CONFIGURE + BUILD VERIFIED (fail-closed CMake).
P7 session persistence: spec only, not wired.
P8 doc reconciliation: 3 docs VOID, the rest open.
P9 GPU quant matrix: inventory only, gaps open.
P10 MSVC acceptance handoff: commands only, not executed.

## 5. Certification law check

HANDOFF_TO_AGENT != DONE
SOURCE_WIRED != RUNTIME_REACHED
RUNTIME_REACHED != TOKEN_SURVIVED
TOKEN_SURVIVED != PERFORMANCE_PASS
BUILD_PASS != E2E_PASS
NOT_RUN != PASS

Current state: build pass; CPU tokens survive; GPU tokens survive but are
numerically wrong; performance fails; chat E2E not run; one numerical test
fails. No gate may be promoted; CERTIFIED=0 is correct.

## 6. Prioritized closure sequence

1. Commit the 2-line CMakeLists.txt fix and re-run the full `all` build.
2. Fix deep2_multitoken_decode_parity (serial vs batched prefill, 0.4955).
3. Localize GPU Q4_K packed GEMV divergence by single-layer diff vs CPU Q4_K.
4. Re-baseline gate_ledger.json to HEAD; update G15 with measured 7.8 TPS.
5. Enumerate the 58 backlog items with SOURCE_PATCHED / BUILD_VERIFIED /
   E2E_CLOSED / CERTIFIED counters.
6. Reconcile or VOID the remaining milestone docs, starting with
   MILESTONE_COMPLETION_SUMMARY.md.
7. Run the two skipped tests; close or document why they skip.
8. Obtain explicit authorization before pushing; keep RELEASE=HELD.

## 7. Bottom line

The product is real, builds, and generates tokens on CPU and GPU, but it is not
certifiable: one numerical test fails, GPU output is wrong, throughput is ~5% of
the gate, the gate ledger is 1,105 commits stale, the 58-item backlog is
unenumerated, and the milestone documents still assert completion. The
immediate concrete blockers are the uncommitted build fix, the failing
prefill-parity test, and the unreconciled ledger/backlog.