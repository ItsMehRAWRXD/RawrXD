# Master Gap and Milestone Register — 2026-11-28

HEAD: 99b0888f56
Branch: integration/combined-2026-11-25
Posture: CERTIFIED=0 RELEASE=HELD PROMOTE=0 PUSHED=0
Source audit: evidence/GAPS_AND_MILESTONES_AUDIT_2026-11-28.md

## A. Gap register

| ID | Sev | Gap | Evidence | Owner work needed |
|---|---|---|---|---|
| GAP-001 | P0 | Batched prefill diverges from serial (maxAbs 0.4955, hidden 2.1268, tol 1e-3); decode NOT_RUN | ctest #74 deep2_multitoken_decode_parity | Fix batched prefill path; re-run test |
| GAP-002 | P0 | GPU Q4_K packed GEMV finite but wrong logits | PERF_AND_GPU_QUALITY.md | Single-layer GPU vs CPU Q4_K diff |
| GAP-003 | P0 | G15 throughput 7.8 TPS vs 150 TPS | gate_ledger.json:19 | Hot-path profiling + optimization |
| GAP-004 | P0 | 10/23 archs fail single forward; no regression test | DEEP2_NATIVE_FORWARD_MATRIX_23MODELS.md:39 | Add per-arch forward regression |
| GAP-005 | P0 | Chat E2E unverified (prior 300 s hang) | AUDIT_IDE_FULL_2026-11-25.md:47 | Run --chat-smoke with receipt |
| GAP-006 | P1 | g_moe fix uncommitted (2 lines CMakeLists.txt) | git diff CMakeLists.txt | Commit with build receipt |
| GAP-007 | P1 | BUILD_AUDIT_2026-11-28.md stale (>=2 breaks claimed) | that file vs exes 21:00 | Reissue audit after full build |
| GAP-008 | P1 | Full `all` build not re-run (346 exes) | ninja -t targets all | Run to completion |
| GAP-009 | P1 | 2 tests skipped (#7 h11 prefill, #73 persistent KV) | ctest output | Close or document |
| GAP-010 | P1 | Gate ledger 1,105 commits stale | rev-list 4213f56908..HEAD | Re-baseline to HEAD |
| GAP-011 | P2 | Q8_K no GPU kernel; Q4_1/Q5_1/IQ4_NL shader-only; Q6_K FP32; MoE router stub | WORKPACKAGES_2026-11-25.md sec 9 | Implement/dispatch |
| GAP-012 | P2 | Session restore orphaned (Win32IDE_Session.cpp not linked) | Package 7 | Resolve duplicate symbols; link |
| GAP-013 | P2 | DAP dead (DapService nonexistent; DAPServer never instantiated) | AUDIT_IDE_FULL_2026-11-25.md:71 | Implement or remove |
| GAP-014 | P2 | Completion popup keyword-only; model output dropped | Package 5 | Route model output |
| GAP-015 | P2 | Shell blocklist misses ; \| > %VAR% & | deep2_agentic_loop.cpp:6131-6140 | Harden parser |
| GAP-016 | P2 | HTTP server scaffold; no rate limiting; enterprise absent | api_server.cpp:446-518 | Add controls |
| GAP-017 | P2 | Hardcoded F:\rawrxd / C:\RawrXD_IDE.log paths | main_win32.cpp:17-39,309 | Config-driven paths |
| GAP-018 | P2 | Crash matrix incomplete (no-PDB, BREAKPOINT, SO-WER, terminating) | Package 4 | Complete matrix |
| GAP-019 | P2 | Hygiene: 5,920 root entries; 2,049 dirty (36 M / 801 ?? / 1,212 D) | git status | Triage and commit |
| GAP-020 | P3 | 58-item backlog never enumerated | AUDIT_IDE_FULL_2026-11-25.md:131 | Enumerate and track |
| GAP-021 | P3 | Milestone docs unreconciled | section B | VOID or reconcile |
| GAP-022 | P3 | Contradictory certified docs (3 VOID, rest not) | Package 8 | Reconcile all |
| GAP-023 | P3 | Push withheld (0 pushed) | SESSION_DISPOSITION_2026-11-28.md | Explicit authorization |

## B. Milestone register

### B1 Gate milestones (ledger baseline 4213f56908)

| ID | Gate | Status |
|---|---|---|
| M-G01 | freeze baseline | PASS |
| M-G02 | explicit cross-device transfer | PASS |
| M-G03 | independent device budgets | PASS |
| M-G04 | concurrent-safe residency | PASS |
| M-G05 | native quant coverage | PASS (Q2_K/Q3_K; Q4_K bit-identical) |
| M-G06 | cross-arch parity | PARTIAL (nemotron_h FAIL) |
| M-G07 | DeepSeek 671B | BLOCKED (no 671B GGUF) |
| M-G08 | full numerical correctness | PARTIAL (ctest #74) |
| M-G09 | streaming bf16 nanoquant | OPEN |
| M-G10 | continuous generation | PARTIAL |
| M-G11 | secondary GPU KV | OPEN |
| M-G12 | long context 1M | OPEN |
| M-G13 | GPU deck scheduler | OPEN |
| M-G14 | speculative | OPEN |
| M-G15 | 150 TPS | BLOCKED (7.8 TPS) |
| M-G16 | IDE server | BLOCKED (Qt ABI) |
| M-G17 | agentic tool integrity | OPEN (candidate only) |
| M-G18 | swarm | OPEN |
| M-G19 | endurance | OPEN |
| M-G20 | release provenance | OPEN |

Roadmap phase 1: 01-05 PASS; 06 BLOCKED (no V3).

### B2 Document milestones

| ID | Document | Claim | Status |
|---|---|---|---|
| M-D01 | MILESTONE_1_COMPLETE.md | validation framework complete | Unreconciled |
| M-D02 | MILESTONE_2_COMPLETE.md | golden reference operational | Unreconciled |
| M-D03 | MILESTONE_3_COMPLETE.md | perf baseline operational | Unreconciled |
| M-D04 | MILESTONE3_INTEGRATION_COMPLETE.md | integration complete | Contradicts evidence-pending doc |
| M-D05 | MILESTONE_4_STRESS_TESTING.md | stress infra | Unreconciled |
| M-D06 | MILESTONE_COMPLETION_SUMMARY.md | 22/22 PASSED, PROD READY | CONTRADICTED |
| M-D07 | 90_DAY_DELIVERABLE_COMPLETE.md | production-ready | Unreconciled |
| M-D08 | TOKENIZER_MILESTONE3/4/5 | tokenizer milestones | Unreconciled |
| M-D09 | SWARMV29_BUILD_MILESTONE.md | swarm build | Unreconciled |
| M-D10 | DAP_INTEGRATION_MILESTONE.md | DAP integration | Superseded (DAP dead) |
| M-D11 | docs/SOVEREIGN_COPILOT_BACKLOG.md M0-M6 | canonical list | No status, 2026-04-02 |
| M-D12 | docs/IDE_MASTER_PROGRESS.md | ~200 items / 63 done | Stale, 2026-03-20 |

### B3 Work packages

| ID | Package | Status |
|---|---|---|
| M-P03 | LSP regression | CLOSED 16/16 |
| M-P04 | crash fault injection | mechanism only |
| M-P05 | completion routing | traced; popup keyword-only |
| M-P06 | build integrity | CONFIGURE + BUILD VERIFIED |
| M-P07 | session persistence | spec only |
| M-P08 | doc reconciliation | 3 VOID, rest open |
| M-P09 | GPU quant matrix | inventory only |
| M-P10 | MSVC acceptance handoff | commands only |

## C. Closure order

1. GAP-006 commit CMake fix; GAP-008 full build.
2. GAP-001 fix prefill parity.
3. GAP-002 GPU Q4_K localize.
4. GAP-010 re-baseline ledger; GAP-003 G15.
5. GAP-020 enumerate 58 backlog.
6. GAP-021/022 reconcile or VOID milestone docs.
7. GAP-009 run skipped tests.
8. GAP-023 push only with explicit authorization.

## D. Invariants

BUILD_PASS != E2E_PASS
RUNTIME_REACHED != TOKEN_SURVIVED
TOKEN_SURVIVED != PERFORMANCE_PASS
NOT_RUN != PASS
CERTIFIED=0 until all P0 close with reproducible evidence.