# RawrXD — Authoritative Implementation Ledger

Single ledger for the B282–B301 production-reconciliation campaign. Each
milestone records three separate states, never merged:

* **Implemented** – source/config change exists on the branch.
* **Compiled** – a build of the recorded commit succeeded (where, how).
* **Runtime-verified** – the change was executed and its effect observed.

`NOT_RUN != PASS`. Local Linux evidence is from one box (Debian 13, x86-64,
8 cores, GCC 14.2 / Clang 19.1.7, CMake 3.31.6); Windows can only be
verified by GitHub Actions. Starting evidence: the December 7 reconciliation
audit (no inspected member above *Integrated*, 32/100).

Policy: `AGENTS.md` (PassiveRoleNotRoleplay MOTD) — fail-closed, no invented
PASS, no modification of sealed certification evidence. No file under
`evidence/` or `certification/` was edited by B282.

---

## B282 — Build and CI recovery

Branch: `rawrxd/b282-build-recovery` (local; see *Push status*).

| Commit | Content |
| --- | --- |
| `b840d43d` | M02 merge of `main` into `codex/reap-production-closure` |
| `6f59b6e9` | M03–M07, M14 CMake + portability fixes |
| `4bbcd235` | M08–M11 workflows |
| `23ceb611` | M01/M13/M15 ledger + evidence |
| `e3e873ea` | Owner decision: restore closure LICENSE/README/CONTRIBUTING |
| `22da2812` | CI coverage: Linux Clang leg + MASM object check in build.yml |

Baselines: `main` = `b5ff7a07313e1be4ab68e50625a7656f106bf004`,
`codex/reap-production-closure` = `2827d86298c7b6a283bb3f3e9da2e726eb472249`
(both unchanged on the remote at 2026-12-07 13:33 EST).

### Milestone status

| # | Milestone | Implemented | Compiled | Runtime-verified | Evidence |
| --- | --- | --- | --- | --- | --- |
| M01 | Preserve both HEADs + source inventories | YES | n/a | YES (inventories regenerated from `git ls-tree -r -z`, sha256 recorded) | `docs/b282/baseline_heads.txt`, `*_inventory.tsv.gz`; both HEADs are parents of `b840d43d`. Tags not pushed (push blocked). |
| M02 | Reconcile unrelated histories | YES | YES (Linux, see M07) | n/a | `b840d43d` = `git merge --allow-unrelated-histories main` onto closure. 432 main-only paths added; 233 add/add conflicts resolved by blob-history evidence (`docs/b282/conflict_classification.csv`). |
| M03 | `ENABLE_VULKAN` option | YES (already existed on closure; duplicate declaration removed) | YES | YES: `-DENABLE_VULKAN=OFF` configure logs `Vulkan disabled ... skipping find_package` | `final-*.build.log.gz` |
| M04 | Conditional Vulkan discovery | YES | YES | YES: before the fix, an OFF build on a host with libvulkan printed `profiler gate: Vulkan_FOUND=TRUE`; after, discovery is skipped | `CMakeLists.txt` profiler-gate block |
| M05 | Conditional linking of Vulkan targets | YES | YES | YES (configure-level): `RAWRXD_BUILD_DEEP2_ENGINE` defaults to `ENABLE_VULKAN`; Deep2 ON + Vulkan OFF and product-without-Deep2 both fail configure with explicit messages | `configure-linux-novk-deep2on.log`, `configure-linux-novk-requiredeps-default.log` |
| M06 | Isolate Windows-only sources | YES | YES | YES: 36 targets reported NOT BUILT on Linux with class + reason, 18 dependent tests DISABLED | `cmake/RawrXDPlatformIsolation.cmake`, `final-*-isolation.tsv` |
| M07 | Repair Linux configuration | YES | **YES** – GCC 14 (Unix Makefiles) and Clang 19 (Ninja), Vulkan OFF, clean build exit 0 at `4bbcd235` | YES (via M14) | `final-gcc-novk-make.build.log.gz`, `final-clang-novk.build.log.gz` |
| M08 | Clang workflow fails on configure/compile failure | YES | NOT_RUN (Windows CI) | NOT_RUN | `build.yml` `build-windows-clang` |
| M09 | CI reporter permissions | YES (`checks: write`, `pull-requests: write` in `tests.yml`) | n/a | NOT_RUN | Failure cited: job 144349358807, "Resource not accessible by integration" |
| M10 | Windows CPU-only build config | YES (`build.yml` variant `cpu`) | NOT_RUN | NOT_RUN | — |
| M11 | Windows Vulkan build config | YES (`build.yml` variant `vulkan`, LunarG SDK action) | NOT_RUN | NOT_RUN | — |
| M12 | Compile canonical IDE target `RawrXD-Win32IDE-Native` | YES (explicit CI step + receipt) | **NOT_RUN** – Windows-only target; requires CI | NOT_RUN | — |
| M13 | Review superseded queued CI runs | YES (plan) | n/a | **YES**: 221 of the 285 planned runs cancelled (each re-checked still queued and still superseded, all confirmed `completed/cancelled`); the other 64 were no longer queued | `docs/b282/ci_cancelled_superseded_runs.tsv` |
| M14 | Native regression tests runnable here | YES | YES | **YES**: 91 registered; 71 Passed, 2 Skipped (SAPI, exit 77), 18 Disabled (target not built on Linux), 0 Failed — GCC and Clang | `final-*-ctest.log/.xml` |
| M15 | Commit-specific build evidence | YES (local, `docs/b282/evidence-4bbcd235/`) | — | Windows/CI evidence NOT_RUN | `SHA256SUMS` |

### M02 conflict decisions

Rule (applied mechanically, per file, using full blob-less history of both
branches):

| Class | Count | Resolution |
| --- | --- | --- |
| main's blob appears in closure's history of the path (`closure_supersedes`) | 38 | closure |
| neither blob appears in the other's history (`divergent`); closure's last change is newer in every case | 191 | closure |
| closure's blob appears in main's history (`main_supersedes`) | 4 | `src/main.cpp`: **main**. `LICENSE`, `README.md`, `CONTRIBUTING.md`: initially main, then **closure** by owner decision (see below) |

**Owner decision (2026-12-07, after review):** `LICENSE`, `README.md` and
`CONTRIBUTING.md` are restored byte-for-byte from pre-merge closure
`2827d862` (MIT license and copyright notices preserved). main's versions
(2026-12-03: "Replace MIT License with placeholder text", "Revise README
content and add humor", "Simplify CONTRIBUTING.md") were reviewed; they
contain no factual documentation content (README: 3 lines of jokes,
LICENSE/CONTRIBUTING: placeholder text), so **nothing was carried over**.
`src/main.cpp` keeps main's version as decided in M02. Every main version of the 229 closure-resolved files remains
reachable through the merge's second parent (`b5ff7a07`).

### Local build/test commands (all at `4bbcd235`)

```
CC=gcc CXX=g++ cmake -S . -B b -G "Unix Makefiles" -DCMAKE_BUILD_TYPE=Release \
  -DENABLE_VULKAN=OFF -DGGML_VULKAN=OFF -DRAWRXD_REQUIRE_PRODUCT_DEPS=OFF
cmake --build b --parallel 8        # exit 0
(cd b && ctest -j4 --timeout 300)   # 71 passed, 2 skipped, 18 disabled, 0 failed

CC=clang CXX=clang++ cmake -S . -B c -G Ninja ...same flags...   # build exit 0, same ctest result
```

`tests/quant_scalar_smoke` (GCC build) sha256
`9a054c8dcb0bfb4e4bf8ef070bd8a9c27bba953ffbdbd4954323e5c490b3746a`, output
`quant_scalar_smoke: PASS (Q5/Q6, 132 short-tail cases)`.

Linux **Vulkan ON** (`-DENABLE_VULKAN=ON`, Vulkan 1.4.309 headers + glslc):
configure OK, **build FAILS** – 20 Deep2 Vulkan tools still include
`<windows.h>` (`src/deep2/deep2_execution_trace.hpp`, `tools/deep2_bench_tps.cpp`)
and `strata_bridge_acceptance` reads a UTF-16 `src/GGUFLoader.h`;
`deep2_engine_lib` itself is MSVC-only (unguarded `/EHsc`, ml64). Recorded
as a B285 blocker, not a B282 pass (`linux-vulkan-on_failed_targets_m2.tsv`).

### Fail-closed behaviour changes to note

* With `ENABLE_VULKAN=OFF`, product targets (RawrXD-Win32IDE-Native,
  RawrXD-CLI-V2, rawr-reap) previously built **without Deep2 silently**
  because `RAWRXD_REQUIRE_PRODUCT_DEPS` was declared only inside
  `if(ENABLE_VULKAN)`. It is now global and defaults ON; CPU-only CI passes
  `-DRAWRXD_REQUIRE_PRODUCT_DEPS=OFF` explicitly (non-certifying).
* Windows `Win32` (32-bit) matrix legs removed: the project rejects 32-bit at
  configure, so they could never pass. ARM64 is manual-only.

### Push status

Pushed 2026-12-07 ~16:36 EST with the owner's new token (earlier token got
403): branch `rawrxd/b282-build-recovery` and baseline tags
`b282-baseline/main-b5ff7a07`, `b282-baseline/closure-2827d862`.
Draft PR into main: https://github.com/ItsMehRAWRXD/RawrXD/pull/258

### Superseded queued runs (M13)

Initial inventory at 2026-12-07 ~14:00 EST: 995 queued runs listed by the API.
Rule: same workflow + same branch + same event; keep the newest queued run,
cancel older ones. `workflow_dispatch`/`schedule` runs are never touched.
285 candidates were planned. The first attempt got 403 (token lacked
Actions: write). With the new token (16:40 EST): every planned run was
re-checked to be still queued and still superseded (older than the newest
queued run of the same workflow/branch/event). 221 were, and all 221 were
cancelled (verified `completed/cancelled`). The other 64 had left the queue.
None of the 48 queued runs of `rawrxd/b282-build-recovery` were cancelled.
A further 110 queued runs became superseded later; they were not cancelled
because they are outside the authorized plan.
List: `docs/b282/ci_cancelled_superseded_runs.tsv`.

### Sibling closure branches (input to B283)

38 `codex/closure-*-20261207` branches (not ~60): all share history with
closure; 12 are fully contained in closure `2827d862`; 26 carry 2–14
unmerged commits each. Not merged in B282 (`docs/b282/sibling_closure_branches.tsv`).

---

# Consolidation campaign B283–B297

Branch: `rawrxd/consolidation`, created from B282 head
`682b66a6756c8bf8f1215ef07a00f50d297f2c72` (PR #258 branch, not modified).
Executed on the Linux box (Debian 13, GCC 14.2). Windows/MSVC/ml64/Win32
targets cannot be built here; every such item is **UNVERIFIED (Windows CI)**.
B297 (main promotion) and any branch archival/deletion require explicit owner
approval and are not started.

Standard local verification command (per batch):

```
CC=gcc CXX=g++ cmake -S . -B b -G "Unix Makefiles" -DCMAKE_BUILD_TYPE=Release \
  -DENABLE_VULKAN=OFF -DGGML_VULKAN=OFF -DRAWRXD_REQUIRE_PRODUCT_DEPS=OFF
cmake --build b --parallel 7
(cd b && ctest -j4 --timeout 300)
```

## B283 — Repository preservation

Snapshot time 2026-12-07 17:29 EST. Box path `/workspace/rawrxd-preserve/`.
Script and log: `docs/b283/preserve.sh`, `docs/b283/preserve.log` (first
attempt failed on a bad output path, `bundle_create_exit=128`, kept as
`preserve_attempt1_failed.log`; the exit-code checks caught it).

| # | Milestone | Status | Evidence |
| --- | --- | --- | --- |
| M01 | Full-object mirror of every remote ref | DONE | `git clone --mirror https://github.com/ItsMehRAWRXD/RawrXD.git rawrxd.git` exit 0; 4.1 GB |
| M02 | Mirror covers all live branch heads | DONE | `git ls-remote 'refs/heads/*'` after the mirror: 743 heads; mirror: 743 heads; `diff` empty (no branch moved during capture) |
| M03 | Refs manifest (ref, sha) | DONE | `docs/b283/refs_manifest.tsv`: 1218 refs = 743 heads + 119 tags + 356 `refs/pull/*` |
| M04 | Source mirror connectivity check | DONE | `git fsck --connectivity-only` exit 0 |
| M05 | Bundle of all refs | DONE | `git bundle create rawrxd_all_refs.bundle --all` exit 0; 4,277,047,266 bytes |
| M06 | Bundle SHA-256 | DONE | `077dd3a8fbcd9cd5aa9a9a8ba8887aae1849efd8f373a8106f4f1cef7e40e295` (`docs/b283/rawrxd_all_refs.bundle.sha256`) |
| M07 | `git bundle verify` | DONE | exit 0, "The bundle records a complete history" |
| M08 | Bundle head list equals manifest | DONE | `git bundle list-heads` = 1219 lines = the 1218 manifest refs + `HEAD` (b5ff7a07); no other difference |
| M09 | Restore test: fetch bundle into a fresh bare repo | DONE | `git init --bare` + `git fetch <bundle> '+refs/*:refs/*'` exit 0 |
| M10 | Every restored ref sha equals manifest | DONE | 1218/1218, `diff` empty (`docs/b283/restore_diff.txt`, 0 bytes); 743/743 heads |
| M11 | Restored repo object integrity | DONE | `git fsck --connectivity-only` exit 0; `git fsck --full` on the restored repo exit 0 (`restore_fsck_full_exit=0`, finished 2026-12-07 17:33 EST) |
| M12 | 275 contained branches with tip-only code named | DONE | `docs/b283/contained_history_only_code_275.tsv` (275 rows, all 275 present in bundle with tip sha) |
| M13 | B282 baselines preserved | DONE | tags `b282-baseline/main-b5ff7a07`, `b282-baseline/closure-2827d862` present on remote and in bundle |
| M14 | Preservation policy recorded | DONE | No 743 preservation tags pushed to GitHub (by instruction). Preservation = bundle + manifest on the box. **Not immutable**: single copy on one box volume; an off-box copy is an owner decision. No branch or tag deleted. |
| M15 | Local-only RAMF/RGIE/Genesis Curriculum source | NOT DONE HERE | On no branch; handled by the separate job on the owner's PC (Lane A/E). Not in this bundle. |

## B284 — B281 and Wave 27

All merges are `--no-ff` merges of the remote tips onto `rawrxd/consolidation`;
no conflicts, no deletions. Evidence: `docs/consolidation/evidence/b284/`.

| # | Milestone | Status | Evidence |
| --- | --- | --- | --- |
| M01 | Create consolidation branch from B282 head | DONE | `rawrxd/consolidation` @ `682b66a6` |
| M02 | Merge `codex/b281-trace-link-recovery` (`af25ea6da8`) | DONE | merge `55c24a64` (+4 CMake lines: Deep2 trace sources + `rawrxd_compression_core` link) |
| M03 | Merge `codex/wave27-transfer-record-cleanup-b261-b280` (`f7ea66af06`) | DONE | merge `226378c3` |
| M04 | Merge `codex/wave27-b261-280-master-complement-20261207` (`8b63cd7809`) | DONE | merge `39ed3ef7` |
| M05 | Merge `codex/wave27-deep2-service-lifecycle-lock-20261207` (`e7226fb470`) | DONE | merge `2b2fcac9` |
| M06 | Merge `codex/wave27-b261-280-closure-20261207` (`cb6983ed00`) | DONE | merge `14a34ab2` |
| M07 | No regression by merge | DONE | all five merges conflict-free, insertions only except 1 line in transfer code (`git diff --stat` per merge) |
| M08 | Configure (GCC, Vulkan OFF) | PASS | exit 0 at `14a34ab2` |
| M09 | Build | PASS | `cmake --build b --parallel 7` exit 0 |
| M10 | CTest | PASS (Linux) | 91 registered: 71 passed, 2 skipped (SAPI, exit 77), 18 disabled (Windows-only targets), 0 failed |
| M11 | Wave 27 master-complement validator + unit tests | PASS | validator exit 0; `unittest` 10 tests OK |
| M12 | Wave 27 master-links validator + unit tests | PASS | validator exit 0; `unittest` 8 tests OK |
| M13 | Deep2 service lifecycle contract tests | PASS | `unittest` 4 tests OK |
| M14 | REAP transfer exception-cleanup test | PASS (GCC) / UNVERIFIED (MSVC) | `c++ -std=c++17 -Wall -Wextra -Werror -pedantic` exit 0, binary exit 0; MSVC leg only in CI |
| M15 | B281 Deep2 trace link fix compiles/links | UNVERIFIED (Windows CI) | `deep2_exec_trace` is inside the Vulkan/MSVC block; not built on Linux with Vulkan OFF |

## B285 — Linux build blockers, Deep2 portability, thermal recovery

Linux = GCC 13, `-DCMAKE_BUILD_TYPE=Release -DRAWRXD_REQUIRE_PRODUCT_DEPS=OFF`.
Evidence: `docs/consolidation/evidence/b285/` (Vulkan-ON build rounds, ctest,
thermal) and `docs/consolidation/evidence/b286/` (full re-verification at the
B286 head, which contains every B285 commit).

| # | Milestone | Status | Evidence |
| --- | --- | --- | --- |
| M01 | `deep2_execution_trace.hpp` includes `<windows.h>` unguarded | FIXED | `2498742195` |
| M02 | `quant_dot_dispatch` missing `<cstring>`; `deep2_bench_tps` RAM counters via `/proc` off-Windows | FIXED | `2498742195` |
| M03 | `GGUFLoader.h` stored as UTF-16 (GCC cannot read it) | FIXED (UTF-8, content identical) | `2498742195` |
| M04 | `VirtualAlloc`/`VirtualFree` in `vulkan_compute.cpp`, `deep2_strata_bench.cpp` | FIXED: new `src/deep2/PortablePageAlloc.hpp` (`rawrxd::PageAlloc/PageFree`: VirtualAlloc on Win32, mmap elsewhere) | `e7749bca4e` |
| M05 | Remaining Linux Vulkan-ON compile errors | FIXED: `deep2_exec_trace.cpp` `QuantDot::BackendStats` (wrong qualifier, a bug on every compiler); `TensorView.hpp` aligned free; `universal_gguf.hpp` `::ggml_type`; both flight recorders CRT guards + `<functional>/<cstdlib>`; `RawrXD_Interfaces.h` HWND/UINT off-Windows; `streaming_gguf_loader.cpp` fopen/fseeko; strata_chat `fopen_s`; lifecycle_probe windows.h; agentic_repair popen; `<cstdarg>`/`<cfloat>` includes; `src/plugins/MemoryPlugin.hpp` UTF-16→UTF-8 | `e7749bca4e` |
| M06 | Linux Vulkan-ON configure + build | PASS | configure exit 0, build exit 0 (`b285/vk-build3-build.log.gz`; rounds 1–2 exit 2 kept as evidence); again exit 0 at `09239594` (`b286/status.log`) |
| M07 | `deep2_engine_lib` on Linux | **BLOCKED** | Excluded by platform isolation. Exact blockers: (1) `CMakeLists.txt` sets `/EHsc /std:c++20` on the target without `if(MSVC)`; (2) links `${_DEEP2_MASM_OBJECTS}` (ml64 output, no GAS port in tree); (3) `src/deep2/Deep2Engine.cpp` syntax probe: `HeapValidate`, `GetProcessHeap`, `_aligned_malloc/_aligned_free`, `FLT_MAX` (missing `<cfloat>`), `minv` undeclared; `src/deep2/vwa/PackagePhysicalBackend.hpp`: `LPCWSTR`, `HMODULE`, `GetModuleHandleExW`, `GetModuleFileNameW`, `_ReturnAddress`; `src/deep2/PolicyApply.hpp`: `std::min(const uint64_t&, unsigned long long)` type mismatch. (2) needs ml64 or a reviewed port; not stubbed. |
| M08 | Thermal sources recovered (not skipped) | DONE | `b956eb796a`: `src/thermal/**` (except `metrics.json`, B282 copy kept), `src/core/thermal_plugin_loader.hpp`, `src/tool_registry_thermal.cpp` from `codex/source-sync-b9e61221/2026-02-12-nsh4`; clean-only thermal files from `work/v0-first-divergence` (21 files there carry conflict markers; their HEAD side equals nsh4, so nsh4 was used) |
| M09 | `predictive_throttling.hpp` shared memory off-Windows | DONE | `eab137b0a3`: POSIX `shm_open/ftruncate/mmap`, `munmap/shm_unlink` on detach, `SOVEREIGN_SHM_POSIX_NAME`, owner flag |
| M10 | `tests/thermal/CMakeLists.txt` | DONE | `eab137b0a3`: `thermal_system_unit` on all platforms; Windows hardware tests built but `DISABLED` with reason + labels `thermal-hardware`/`thermal-gpu`; harness only with Vulkan; `NOMINMAX` on WIN32 |
| M11 | Thermal unit test (Linux) | PASS | standalone project configure/build/ctest exit 0, 14 cases (`b285/thermal.log`, `b286/subprojects.log`) |
| M12 | Thermal hardware tests (NVMe/GPU sensors) | UNVERIFIED (Windows hardware) | registered DISABLED with reason; need a Windows host with the sensors |
| M13 | Vulkan-ON CTest (Linux, no GPU) | PARTIAL | 77 run: 71 pass, 2 skipped (SAPI, exit 77). FAIL: `deep2_argmax_fixtures`, `deep2_vulkan_matvec_fixtures` (no physical GPU; lavapipe ICD tried, still fails) = NOT VERIFIED. NOT RUN: `deep2_vulkan_gdn_dispatch`, `rawr_reap_runtime_plan` (executables need `deep2_engine_lib`, M07) |
| M14 | Other UTF-16 headers | NOT CONVERTED (not blocking) | Only blocking files converted. UTF-16 headers remain under `src/agentic/`, `include/`, `evidence/` |
| M15 | MSVC / ml64 / Win32 IDE build of the above | UNVERIFIED (Windows CI) | all changes keep the Win32 path textually (`#ifdef _WIN32`); only CI can confirm |

## B286 — Near-closure merges (52 branches)

All 52 branch tips merged `--no-ff` on local integration branch `wip/b286`, then
into `rawrxd/consolidation` as `8722c263ae` (no-ff). All 52 tips verified as
ancestors of the result. Per-branch list: `evidence/b286/b286_list.txt`; every
conflict resolution with its verification: `evidence/b286/b286_resolutions.tsv`.
Add/add conflicts keep ours at the original path and theirs byte-for-byte
under a suffixed name with references updated.

| # | Milestone | Status | Evidence |
| --- | --- | --- | --- |
| M01 | 33 branches merge cleanly | DONE | `b286_list.txt` |
| M02 | wave26 parity capture (`39e44cc9`) | DONE | NativeLogitCapture formatting; wave26 validator triplet → `_source_bound` |
| M03 | closure-wave23 b181-200 (`d0404999`), wave20 b181-200 | DONE | suffixes `crosswalk15`, `_wave20beacon`; validators updated |
| M04 | closure-wave22 (`00e277a3`), closure-wave19 (`b43f9e9f`) | DONE | suffixes `sixledger`, `crosswalk` (an erroneous edit to ours' test file was reverted before commit) |
| M05 | closure-wave16 launcher, wave18 portable release | DONE | workflow ours (superset); `verify_install.ps1` union; pwsh contract PASS, negative 11/11 PASS |
| M06 | closure-wave15 elastic beaconism | DONE | theirs' `beaconism_placement_smoke` block placed before the isolation include; `ElasticResidencyManager` ours (10 hunks) |
| M07 | wave15 b81-100 (`e1d35ad0`), ledger-evidence validation (`84a985b5`) | DONE | suffixes `b81_100`, `mandatory_gates` |
| M08 | wave14 tokenizer | DONE | theirs AuditContract; CMake union; `model_provenance_regression` GCC fix (named local) |
| M09 | wave13 backend / auto-failover, batches21-40 | DONE | ours (registrations already present / tree unchanged) |
| M10 | closure-wave11 (`ed731e19`), closure-wave7 (`a5d08919`) | DONE | ours (stricter); ReapTensorBounds ours, test union 47/0 |
| M11 | closure-wave9 (`f5b014ad`) | DONE | canonical `BeaconismResidency.h` kept (fail-closed `retireDecayed`); pre-existing duplicate declarations in `beaconism_completion_regression` renamed `pinnedRejected*` |
| M12 | Pre-existing failing fileops contract | FIXED | `dfe4b8a6dc`: test checks comment-stripped code (failed on closure and B282 before) |
| M13 | Linux build + CTest at `09239594` | PASS | Vulkan OFF: configure/build exit 0, CTest 73 run, 71 pass, 2 skipped (SAPI), 18 disabled (Windows-only), 0 fail. Vulkan ON: build exit 0, CTest as B285-M13 |
| M14 | `tests/closure_wave` standalone project | PASS after fix | union left two duplicate targets (CMP0002, configure exit 1). `a1a85da9eb` removes them; configure/build exit 0, CTest 32/32. All 10 nested projects + thermal: 0/0/0 (`subprojects.log`) |
| M15 | Regressions found by B286 verification | FIXED | `09239594aa`: `native_logit_parity_test` (independent-capture contract fc87a4c4 vs older same-path test) and `test_elastic_placement_contract` (comment text matched the call search). Workflow python steps: 74 OK / 27 fail; all 27 also fail at the B285 base `e7749bca` (`b285base-wfpy.log`: missing tools from other lineages, Windows-only shell syntax, PEP 668 pip) except the elastic contract, now fixed. `closure-branch-conflict-diagnostics` fails at base too (pre-existing, `ValueError: Expected SHA refers to uninspected ref`) |

Review of the 216 unique-code branches: the 52 merged here are the
near-closure set; Beaconism/Deep2/REAP families go to B287–B289, the IDE
lineage to B290–B291 (path checkout only), Genesis to B292, Sunshine and
ScreenPilot to B294, launcher/packaging to B295. Remaining families are listed
in the B296 certification inventory.

## B287 — Beaconism residency

Work branch `wip/b287` (from `8722c263`), merged no-ff into
`rawrxd/consolidation` as `d1a49924`. Evidence: `docs/consolidation/evidence/b289/`
(one verification run covers B287–B289).

| # | Milestone | Status | Evidence |
| --- | --- | --- | --- |
| M01 | Merge `codex/reap-deep2-beaconism-closure` (`deaef81b3c`) | DONE | `e1390b82ee`; per-hunk resolution in the commit message |
| M02 | Canonical `src/deep2/BeaconismResidency.h` kept, not replaced | DONE | ours (807 lines) + lease API → 950 lines; one `class ResidencyScheduler` owner in `src/`+`include/` |
| M03 | Admission tokens: move-only `Reservation{id, leaseId, generation, device}`, `admitLease`/`releaseLease` | DONE | `e1390b82ee`; `releaseLease` refuses while tickets are open |
| M04 | Completion tickets bound to the admission token in the engine | DONE | `7a13b4ab17`: `Deep2Engine_GpuForward.cpp` `beginPending(reservation)`, `Deep2Engine.cpp` `completePending(reservation)` |
| M05 | Legacy generation-free `setPending`/`complete` fail closed | DONE | `beaconism_residency_scheduler_test` asserts rejection; CTest `beaconism_residency_scheduler` Passed |
| M06 | Older 145-line ResidencyScheduler excluded | DONE | no `*ResidencyScheduler*` file added (`git diff --stat 8722c263 HEAD`) |
| M07 | GPU SSM excluded | DONE | no SSM file added (same check) |
| M08 | Scheduler test under sanitizers | PASS | GCC `-Wall -Wextra -Wpedantic` and clang ASan/UBSan (recorded in `7a13b4ab17`) |
| M09 | closure_wave Beaconism regressions | PASS | `beaconism_capacity`, `beaconism_completion`, `beaconism_prediction`, `reap_package_beaconism_scope` Passed (`cw-ctest-fix.log`); `beaconism_epoch` subproject 1/1 |
| M10 | Scope regression broken by merged reader format | FIXED | `cc91c7d281`: fixtures lacked the record-count prefix the writer emits (`REAPSELF record directory count mismatch` ×6) |
| M11 | Memoryless reader mode | PASS (Linux) | scope regression memoryless open/reopen cases pass |
| M12 | `beaconism_placement_smoke` (links `deep2_engine_lib`) | NOT RUN | `deep2_engine_lib` does not build on Linux (B285-M07) |
| M13 | MSVC compile of `Deep2Engine.cpp`/`Deep2Engine_GpuForward.cpp` | UNVERIFIED | Windows CI only |
| M14 | Beaconism with a real GPU | NOT RUN | no GPU on this box |
| M15 | No duplicate symbol ownership introduced | DONE | single scheduler class; closure_wave configure has no CMP0002 duplicate (exit 0) |

## B288 — Deep2 (cd01 out-of-core)

| # | Milestone | Status | Evidence |
| --- | --- | --- | --- |
| M01 | Merge `codex/cd01-implementation` (`2399b2f1da`) | DONE | `2e46c4bf60`; resolution notes in the commit message |
| M02 | `OutOfCoreRuntime.hpp` Storage interface union | DONE | `valid()` defaults false; `uint8_t*` read forwards to `void*` read |
| M03 | `OutOfCoreRuntime.cpp` hunks 1–8 hand-merged, ours' guards kept | DONE | `2e46c4bf60` |
| M04 | cd01-tip compile errors | FIXED | literal `\n` source lines, duplicate `windowStorageBackedBytes`, `auto` deduction |
| M05 | `SovereignOutOfCoreRuntime` duplicate members (present on the cd01 tip) | FIXED | 15 members declared and defined twice; later copies removed; `g++ -fsyntax-only` clean |
| M06 | OOC regressions | PASS | `out_of_core_runtime_fail_closed/reclaim/vram_reclaim` Passed (CTest); closure_wave `outofcore_restore_regression` Passed. reclaim/vram fail on the cd01 tip; fixtures corrected in `2e46c4bf60` |
| M07 | Quant gates | PASS | `deep2_q5_0_parity`, `deep2_cpu_state_probe` Passed (kept `TARGET ggml-base` guard) |
| M08 | `native_logit_parity_test` (independent capture) | PASS | CTest |
| M09 | Linux Vulkan-OFF build + CTest at `d1a49924` | PASS | configure/build/ctest exit 0; 80 run, 78 pass, 2 skipped (SAPI), 18 disabled, 0 fail (`status.log`, `ctest.log`) |
| M10 | Linux Vulkan-ON | PARTIAL | build exit 0; 84 run, 78 pass; `deep2_argmax_fixtures`, `deep2_vulkan_matvec_fixtures` fail (no GPU device); `deep2_vulkan_gdn_dispatch`, `rawr_reap_runtime_plan` not run (need `deep2_engine_lib`). Same set as B286 |
| M11 | `deep2_engine_lib` on Linux | BLOCKED | unchanged from B285-M07 (unguarded `/EHsc /std:c++20`, ml64 objects, Win32 heap/module APIs, `_ReturnAddress`) |
| M12 | `gate2_manifest_consistency.ps1` merge | DONE | honors `$KquantExe`, else `Resolve-BuildExecutable` |
| M13 | Windows-only TUs (mingw-w64 syntax as partial evidence) | UNVERIFIED | `reap_cli.cpp`: only `_ReturnAddress` (MSVC intrinsic, `PackagePhysicalBackend.hpp:60`, pre-existing at `8722c263`) |
| M14 | CPU/GPU parity on hardware | NOT RUN | no GPU |
| M15 | Sustained inference on a real model | NOT RUN | no model weights or GPU on this box |

## B289 — REAP / REAPSELF

| # | Milestone | Status | Evidence |
| --- | --- | --- | --- |
| M01 | Merge `codex/batches-259-264-cmake-ownership` (`94f49b74da`) | DONE | `30bb1188ef`, clean (15 files) |
| M02 | `native_build_closure.py` dedupes unresolved symbols | FIXED | `59d5a91845`; branch's own test failed (3≠2) on its tip; 6/6 pass; workflow step `native-build-closure.yml` OK |
| M03 | Merge `codex/reap-standalone-completion` (`dca7665725`) | DONE | `45e86330b8`; codec spec + missing `}`, `closeUnlocked()` on open() error paths |
| M04 | REAPSELF completion contracts | PASS | `reapself_completion_contracts` Passed; 15/15 with g++ and clang++ |
| M05 | Package directory regression | PASS | `reapself_package_directory_regression` Passed (fixture rewritten after truncated-footer case) |
| M06 | Self-contained codec + bounded scratch | PASS | closure_wave `reap_selfcontained_codec_test` Passed (C++20 for `std::stop_token`) |
| M07 | `reap_cli.cpp` compile errors inherited from `deaef81b3c` | FIXED | `2e46c4bf60`: undeclared `recordCount`, `t.name`, `Encoder::recordCount`; 49 diagnostics printed a literal `\n` |
| M08 | Scope regression after merge | FIXED | `cc91c7d281` (see B287-M10) |
| M09 | `RAWRXD_BUILD_TESTS=ON` Linux test build | FIXED | `32196bb854`: build exit 2 → 0; CTest 87 run, 85 pass, 2 skipped, 0 fail (`testson-*2.log`). Recovers `agentic-resilience`, `reap_layout_overflow_regression`, `entropy_ticket_identity_regression`, `reapself_sha256_regression` |
| M10 | Root REAP CTest set | PASS | all `reap_*`/`rawr_reap_*` registered tests Passed (`ctest.log`) |
| M11 | Workflow python steps | NO NEW FAILURES | 75 OK / 27 fail; failing set identical to B286 (`wfpy.log` vs B286) |
| M12 | closure_wave project + subprojects + thermal | PASS | 32/32 after M08; 10 subprojects and thermal 0 failures (`subprojects.log`, `thermal.log`) |
| M13 | `rawr_reap_runtime_plan` | NOT RUN | needs `deep2_engine_lib` (B288-M11) |
| M14 | Real-model REAPSELF reconstruction, GPU entropy decode | NOT RUN | no model or GPU |
| M15 | MSVC build of `rawr-reap` | UNVERIFIED | Windows CI only |

## B290 — Win32IDE transplant (path checkout from `work/v0-first-divergence`)

| # | Milestone | Status | Evidence |
| --- | --- | --- | --- |
| M01 | Path-checkout 314 `src/win32app/Win32IDE_*` files missing from consolidation (309 C++ + 5 asm) from `889e2b249a` | DONE | `921e105d33`; 314/314 blob hashes equal source; 0 conflict markers; `.bak_orig`/`.g_ui_excluded` excluded; `docs/consolidation/b290/win32ide_transplant_314.tsv` |
| M02 | No merge of `work/v0-first-divergence` | DONE | path checkout only; branch not an ancestor |
| M03 | Transplant not added to any target | DONE | no CMake change in `921e105d33`; only includer of the one header whose basename collides (`Win32IDE_AgenticIntegration.h`) is the transplanted .cpp itself |
| M04 | Per-file mingw syntax triage of the 314 | RECORDED | 72 PASS, 101 MISSING_HEADER, 81 ERROR, 55 headers, 5 asm; 4 flagged stub (tsv column) |
| M05 | v0 `RawrXD-Win32IDE` target dependency closure | BLOCKED | needs 577 sources absent here (563 exist on v0, incl. 70 deep2 + 171 src/core): `docs/consolidation/b290/v0_win32ide_target_missing_deps_577.tsv`; also option-name clash `RAWRXD_BUILD_WIN32IDE` (OFF on v0, ON for Native here) |
| M06 | Expanded `RawrXD-Win32IDE` target enabled | NOT DONE | blocked by M05; enabling it would add a second owner for Win32IDE symbols already owned by Native |
| M07 | Baseline Native Win32IDE units | RECORDED | 121 units, 115 mingw syntax PASS before B291 |
| M08 | Merge into consolidation | DONE | `b00b6f5718` (no-ff, with B291-M01..M07) |
| M09 | Linux verify after merge | PASS | see B291-M11 |
| M10–M15 | MSVC build / run of transplanted IDE code | UNVERIFIED | Windows CI only; not in any target |

## B291 — IDE + Deep2 target-level declared-vs-defined audit

Evidence: `docs/consolidation/evidence/b291/` (README.md, SHA256SUMS). Tools: `tools/consolidation/`.

| # | Milestone | Status | Evidence |
| --- | --- | --- | --- |
| M01 | win32app placeholder `::GGUFLoader` (Load() returned false, never implemented on any ref) → forward to real `RawrXD::GGUFLoader`; AgentExecutor loads via Open/ParseHeader/ParseMetadata/BuildTensorIndex | DONE | `49bc0e40de` |
| M02 | Real compile errors found by Native cross-compile: DAPServer notify* undeclared (C2039 class), BreakpointManagerPanel `<cstdint>`, DebugWatchFormat incomplete type (from `f3e3f0ad48`), NSDMI default args | FIXED | `e37f5bed65` |
| M03 | Duplicate definitions `Win32IDE::setBreakpoint(const std::string&,int)` / `Win32IDE::startDebugging()` in Win32IDE_Debugger.cpp and Win32IDE_LinkGapHelpers.cpp (both in Native; LNK2005) | FIXED | `3823762738`; Debugger.cpp single owner |
| M04 | Duplicate MedusaDecoder implementation (engine_subsystems.cpp vs MedusaDecoder.cpp, both in deep2_engine_lib) | FIXED | `4b665dfafb` |
| M05 | `Deep2::future::EmitExec` unresolved (callers in deep2_engine_lib); lib listed reduced `FutureConsumerSpace.cpp` (6cdb628456) instead of original split `FutureConsumer_*.cpp` (89b8a13698) | FIXED | `0862185c10`; 7 split TUs listed, filler ConsumerCount (counter never incremented) removed |
| M06 | `Deep2::transformMoEGGUF` unresolved (ReapPhysicalReduceExport.cpp in lib) | FIXED | `fab38f7810` |
| M07 | `ResidencyManager::InvokeCounterCallbacks` declared, never defined on any ref (`git log --all -S`) | FIXED | `6296a5d667`; ResidencyManager.hpp 38 names / 38 defined (`dda_residency.tsv`). The 16 methods reported lost on the PC are all present. `04be584d` is not in the mirror or any remote ref |
| M08 | Merge wip/b290 | DONE | `b00b6f5718`, pushed |
| M09 | Merge `origin/reconcile/ncert-linkage` (12 IDE commits incl. `cb56b83663` 44 sidebar methods recovered) | DONE | `945a2d32d3`; conflicts resolved as in commit message |
| M10 | StaleProcessScanner GCC default-arg | FIXED | `35f08991fd` |
| M11 | Linux verify @ `35f08991fd` | PASS (same as B289 baseline) | VK OFF 80 run/78 pass/2 skipped/0 fail; VK ON 84 run/78 pass, `deep2_argmax_fixtures`/`deep2_vulkan_matvec_fixtures` FAIL (no GPU), `deep2_vulkan_gdn_dispatch`/`rawr_reap_runtime_plan` NOT RUN (need deep2_engine_lib); TESTS=ON 87/87 (85 pass, 2 skipped); closure_wave 32/32; thermal exit 0 (`linux_verify_status.log`, `ctest_*.log`) |
| M12 | Native full mingw link (391 objects + ggml) | RECORDED | 0 multiple definitions; 101 unresolved, all environment (65 Vulkan loader, 32 MASM, 2 ggml-vulkan, `_dupenv_s`, `_exception_code`); 0 project C++ symbols |
| M13 | Declared-not-defined in target headers | RECORDED, NOT CLOSED | 335 prototypes in 479 included headers have no body and are uncalled (`target_decl_audit_native.tsv`); top: Win32IDE.h 71, core/model_memory_hotpatch.hpp 51, deep2/GGMLBackend.hpp 31, HotPatcherSafety.hpp 24, HotPatcher.hpp 23, ollama_blob_parser.h 22, Deep2Locality64.hpp 18 |
| M14 | Win32IDE.h history recovery | ATTEMPTED, NOT APPLIED | 30 have historical bodies (mostly snapshot `1e80dccb12`), 9 do not compile against the canonical class, 41 never implemented. Handed to the owner's PC IDE-completion job (not duplicated here) |
| M15 | MSVC/ml64 link of RawrXD-Win32IDE-Native | UNVERIFIED | Windows CI only |

## B292 — Genesis (path checkout from `work/v0-first-divergence`)

| # | Milestone | Status | Evidence |
| --- | --- | --- | --- |
| M01 | Path-checkout the 27 Genesis product files absent here | DONE | `4f1fb69394`; 27/27 blob hashes equal `889e2b249a`; 0 conflict markers; `docs/consolidation/b292/genesis_transplant_27.tsv` |
| M02 | Regression check vs every historical variant | DONE | normalised (UTF-16→UTF-8, CRLF, BOM) comparison over `git log --all`: v0 is the largest content except `b6ac948b17` variants which contain `<<<<<<< HEAD` markers (rejected) |
| M03 | Genesis Curriculum / RGIE / RAMF | SKIPPED | owner's PC job; no curriculum file in the set (grep -ci curriculum = 0 for all 27) |
| M04 | `omni/OmniGenesisEngine.cpp` mingw `-fsyntax-only` | PASS | exit 0 |
| M05 | `src/asm/genesis_exports.cpp` syntax | PASS | exit 0 with Vulkan headers |
| M06 | `omni/OmniGenesisLoop.cpp` | RESOLVED by M14–M17 (was BLOCKED) | `omni/OmniGenesisLoop.hpp:99` and `:101` declare `s_lastFrameTime` twice (`std::atomic<float>` and `steady_clock::time_point`); only version on any ref; intent ambiguous (cpp:55 assigns a time_point, cpp:129 loads a float) — not guessed |
| M07 | `ide/OmniGenesisPanel.cpp` | RESOLVED by M18 (was BLOCKED) | needed `imgui.h` (not vendored); presentation layer rewritten in native Win32 |
| M08 | Genesis MASM (`src/genesis.asm`, `GenesisP0_*.asm`, `genesis_masm64.asm`) | UNVERIFIED | ml64 only; Windows CI |
| M09 | Build integration | DONE for omni core + panel (M17/M18); Genesis MASM still NOT DONE | no CMake target exists on v0 or here; scripts are PowerShell (`tools/genesis_build.ps1`) — Windows only |
| M10–M13 | Runtime / self-hosting checks | NOT RUN | Windows + MASM toolchain required (ids M14+ were reused for the OmniGenesis fixes below) |
| M14 | Loop: rename time_point to `s_lastFrameTimestamp`, store `s_lastFrameTime` | DONE | `2e59b9dbe2` |
| M15 | Loop: `Init(const Config&)` + inline `Init()` (CWG1397) | DONE | `c4f53eac3a` |
| M16 | Loop: average frame time over the per-second window | DONE | `5ad8260710` |
| M17 | `rawrxd_omni_genesis_core` STATIC + CTests `omni_genesis_loop_behavior` / `omni_genesis_engine`; lifecycle (Stop/Shutdown from callback, repeated cycles, joiners), Resume resets window/frame/tick counters, metrics unpublished before samples or with `enableMetrics=false`; synchronized config getters | DONE | `f9fced9bc9`; GCC 14 TESTS=ON 89/89, Clang 19 2/2, GCC TSan 2/2 (0 reports) |
| M18 | Native Win32 `OmniGenesisPanel` (all 173 ImGui calls mapped; real `RegisterHotKey`), `OmniGenesisPanelHost.h`, View > Omni Genesis Panel (`IDM_VIEW_OMNI_GENESIS` 2036), WIN32-only `rawrxd_omni_genesis_panel` linked into Native(-Ext), Windows smoke CTest | DONE / Windows run UNVERIFIED | `116b6d4ff8`; GCC 14 TESTS=ON 89/89, Clang 19 2/2, GCC TSan 2/2 (0 reports, getter reads 1,418,526, bad 0); mingw-w64 GCC 14 panel + smoke `-Wall -Wextra` 0 warnings, static link exit 0 (imports COMCTL32/GDI32/USER32/KERNEL32/msvcrt); `Win32IDE.cpp`/`Win32IDE_Commands.cpp` mingw objects exit 0 with Native defines. Smoke test NOT RUN (no Windows runtime on box); MSVC NOT RUN (PC offline) |
| M19 | Ledger: record B292-M14..M18 | DONE | `b4043f695b` (docs only) |
| M20 | Windows loop timing: MSVC `sleep_for` rounded the 100 us idle wait to the ~15.6 ms timer tick (MSVC x64 at `b4043f695b`: TPS/FPS 32.0, 49 ticks in 1.55 s). Loop waits on Windows use a per-thread high-resolution waitable timer (`CREATE_WAITABLE_TIMER_HIGH_RESOLUTION`), fallback `sleep_for`; non-Windows unchanged. Owner approved, stays | DONE | `0dbbfb7e3e`; MSVC x64 PC: TPS/FPS 59-60, `ctest -R omni_genesis` 3/3 x3. GCC 14 TESTS=ON 89/89, Clang 19 2/2, GCC TSan 2/2 (0 reports) |
| M21 | Behavior test: replace the `n >= 3` in-callback-Shutdown trigger with a deterministic ordering: the shutdown callback is registered while the loop is Stopping (thread exited, before the restart), so the restarted run numbers ticks from 1. Assert exactly 3 callback invocations and exactly 3 ticks (lower bound: Shutdown never requested; upper bound: loop kept ticking after Shutdown) | TEST CHANGED, box verified / MSVC partial | box, uncommitted: GCC 14 5/5, Clang 19 3/3, GCC TSan 3/3 (0 reports), all `callback tick=3 callback calls=3 tick count=3`. MSVC x64 PC: ctest runs 1-4 3/3; run 5 loop behavior Passed, `omni_genesis_panel_smoke` Failed (reason not yet read); direct loop run PASS `callback tick=3 callback calls=3 tick count=3`. PC paused by parent |
| IDE | Native IDE integration of the OmniGenesis panel (View menu entry wired in source) | BLOCKED | `RawrXD-Win32IDE-Native` MSVC link: 41 unresolved Deep2/Vulkan symbols (`QuantDot::*`, `Deep2::VulkanCompute::*`, `GenericVulkan::MatVec*`, `Qwen4Exp::GDN*`); with `ENABLE_VULKAN=OFF` the Vulkan SDK include path is not added (`vulkan_compute.h` C1083). Root CMake owned by another agent; not edited. IDE panel smoke NOT RUN |

## B293 — RGIE / RAMF / Genesis Curriculum

| # | Milestone | Status | Evidence |
| --- | --- | --- | --- |
| M01–M15 | All | SKIPPED | owner's PC job. `F:\rawrxd\src\asm\rgie` is untracked in git and certified 9/21 RGIE/SELF tests on the PC; not consolidated as a verified component |

## B294 — Sunshine (original lineage) and ScreenPilot

Evidence: `docs/consolidation/evidence/b294/`.

| # | Milestone | Status | Evidence |
| --- | --- | --- | --- |
| M01 | Sunshine world generator path checkout (17 files) from `feature/sunshine-world-generator` `b207870ddd` | DONE | `7d15216f6d`; 17/17 blobs equal; single normalised variant per file on all refs (test tool: other variant smaller) |
| M02 | Linux build fix `src/voxel/PngWriter.hpp:116` `fopen_s` not declared | FIXED | `ea95ca491f` |
| M03 | `tools/sunshine_world_test.cpp` certification | PASS | `g++ -std=c++20 -O2 -Isrc tools/sunshine_world_test.cpp src/voxel/{VoxelMesher,VoxelRasterizer,VoxelWorld}.cpp src/voxel/sunshine/WorldGen.cpp`, exit 0, 19 PASS, `=== ALL CHECKS PASSED ===` (`sunshine_world_test_output.txt`) |
| M04 | Determinism vs branch evidence | PASS | sunshine_island/worldmap/hero PNG sha256 byte-identical to `evidence/sunshine_world_generator_20261021/*.png` on the branch (`sunshine_png_sha256.txt`) |
| M05 | `SunshineSubsystem.cpp`, `Sunshine_Compositor.asm`, `VoxelRenderer` (D3D/Win32) | UNVERIFIED | Windows / ml64 only; no CMake target |
| M06 | Sunshine in a CMake target / CTest | NOT DONE | none exists on the branch; command recorded above |
| M07 | ScreenPilot inventory vs `beacon-residency-001` / `master` (no shared history; layout mirrored as `~dev/rawrxd/`) | DONE | agent_v2.cpp/.h, tool_policy_v2.h, web/screenpilot_authority.js already present with equal blobs; 4 files missing |
| M08 | ScreenPilot tool-authority bridge + self-test + fixture | DONE | `f6e8cb2868`; 4/4 blobs equal beacon = master |
| M09 | `ScreenPilotToolAuthorityBridgeSelfTest` | PASS | built against consolidation's `~dev/rawrxd` AgentToolRegistry.hpp + AgentToolAuthority.cpp, run exit 0, `VERDICT=PASS`, 1 registry invocation, 1 approval (`screenpilot_tool_authority_selftest.txt`) |
| M10 | `~dev/rawrxd/src/deep2/AgentToolRegistry.hpp` variant | NOT CHANGED | beacon's copy (841bc13cdb, Sep 23) has +129 lines vs consolidation's (74eaefb267, Nov 11); kept consolidation's (test passes on it) — flagged for owner review |
| M11 | Win32 ScreenPilot capture (`src/win32app/ScreenPilotCapture.cpp`, already in consolidation) | UNVERIFIED | Windows only |
| M12 | 1,300+ source-drop / staging copies on beacon (`rawrxd_screenpilot_e2e_final_source_drop*`, `_next_missing_batches_002`, ...) | NOT TRANSPLANTED | duplicates of the above, not product paths |
| M13–M15 | Browser/web ScreenPilot E2E (`certify_screenpilot_e2e.ps1`) | NOT RUN | PowerShell + browser + local server |

## B295 — Launcher / packaging (STARTUP.ps1, closure waves 16, 18–21, 23)

Evidence: `docs/consolidation/evidence/b295/`.

| # | Milestone | Status | Evidence |
| --- | --- | --- | --- |
| M01 | Merge `codex/closure-launcher-process-contract-20261207` (`2819d590b0`) | DONE | `ccc1cad51f` (content already present; ancestry only) |
| M02 | Merge `codex/original-launcher-real-gui-process-20261207` (`1999446f34`) | DONE | `1273362593` (content already present) |
| M03 | Merge `codex/original-launcher-receipt-evidence-20261207` (`23f70d7f94`) | DONE | `40dafca7f4`: workflow + `scripts/closure/verify_original_launcher_receipt.py` + 17 tamper/provenance regressions |
| M04 | Closure waves 16 (+comment fix), 18, 19, 20, 21, 23 (+startup-ancestor) | ALREADY CONTAINED | `git rev-list --count HEAD..<branch>` = 0 for all 8 branches |
| M05 | `test_original_launcher_receipt.py` | PASS | 17 tests, OK, exit 0 |
| M06 | closure_wave project | PASS | build 0; 32/32 |
| M07 | Workflow python steps | NO NEW FAILURES | 76 OK / 27 fail; failing set identical to B289 (`wfpy.log`) |
| M08 | `STARTUP.ps1`, `scripts/test_native_launcher_process_contract.ps1`, `tests/test_original_launcher_gui_contract.ps1` | NOT RUN | PowerShell + Windows GUI; no pwsh on the box |
| M09 | Real STARTUP child → native GUI window → clean close | UNVERIFIED | Windows CI (`native-launcher-process-contract.yml`, `original-launcher-receipt-integrity.yml`) |
| M10–M15 | Portable release packaging (wave18/20/21 receipts) runtime | UNVERIFIED | Windows CI only |

## B296 — Certification of `rawrxd/consolidation` (pre-promotion)

Evidence: `docs/consolidation/evidence/b296/` (logs at HEAD `229d08197c`, `b296_unmerged.tsv` = ref/ahead/date/merge-base/files, `b296_small.tsv` = ref/ahead/date/files/paths differing from HEAD).

| # | Milestone | Status | Evidence |
| --- | --- | --- | --- |
| M01 | Linux build, Vulkan OFF (gcc Release, `RAWRXD_REQUIRE_PRODUCT_DEPS=OFF`) | PASS | configure 0, build 0; ctest 80 run, 78 pass, 2 skipped, 0 fail (`ctest.log`) |
| M02 | Linux build, Vulkan ON | BUILD PASS / 2 FAIL | build 0; ctest 84: 78 pass; `deep2_argmax_fixtures`, `deep2_vulkan_matvec_fixtures` FAIL (no Vulkan device on box); `deep2_vulkan_gdn_dispatch`, `rawr_reap_runtime_plan` NOT RUN (required binary not built in this config) (`vk-ctest.log`) |
| M03 | Linux build, TESTS=ON | PASS | 87/87 (`testson-ctest.log`) |
| M04 | closure_wave project | PASS | 32/32 (`cw-ctest.log`) |
| M05 | Thermal check | PASS | exit 0 (`thermal.log`) |
| M06 | Win32IDE-Native mingw cross link (at `35f08991fd`, recorded in B291 evidence) | 0 DUPLICATE SYMBOLS | 101 unresolved, all environment (Vulkan loader 65, MASM 32, ggml-vulkan 2, `__imp__dupenv_s`, `_exception_code`); MSVC link UNVERIFIED |
| M07 | Declared-vs-defined audit (IDE / deep2 / reap) | RECORDED | B291 section + `evidence/b291/`; 335 declared-not-defined prototypes, none referenced by the link; ResidencyManager 38/38 defined. IDE completion owned by PC job (`F:\rawrxd\src\deep2`) |
| M08 | GitHub Actions on `229d08197c` (128 check runs) | NOT COMPLETE | at time of recording: 6 completed/skipped, rest queued; no Windows/MSVC/ml64 result yet |
| M09 | Remote branch inventory | DONE | 745 remote refs; 448 have commits not in consolidation |
| M10 | Classification of the 448 | DONE | 138 unrelated history, 96 huge (>20k files), 15 large, 72 medium, 127 small |
| M11 | Small/medium (≤200 files, 199 branches) content check | DONE | 3 content-contained (0 differing paths: `codex/closure-conflict-diagnostics-20261207`, `codex/closure-wave12-model-fit-safe-budget-20261207`, `codex/wave15-81-100-evidence-rotation-20261207`); 196 have differing paths (may be older versions of files HEAD already has newer) |
| M12 | Per-branch disposition of the 196 + 249 larger/unrelated | NOT DONE | needs owner triage; nothing silently excluded — full lists in TSVs |
| M13 | Genesis (`omni/OmniGenesisLoop.hpp:99/101` duplicate `s_lastFrameTime`), `ide/OmniGenesisPanel.cpp` needs `imgui.h` | RESOLVED (B292-M14–M18); MSVC/Windows runtime UNVERIFIED | see B292 |
| M14 | Windows-only items (MSVC, ml64 MASM, Win32 GUI, STARTUP.ps1, Sunshine D3D, ScreenPilot capture) | UNVERIFIED | Windows CI only |
| M15 | B297 main promotion / branch archival | NOT STARTED | requires explicit owner approval |
