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

### B282 CI recovery on PR #258 (2026-12-07, after 682b66a6)

All of these are ordinary commits on `rawrxd/b282-build-recovery`, with no force-push.

| Commit | Fix |
|---|---|
| 431a9c1e9 | `.gitmodules` maps five orphan gitlinks (colibri → JustVugg/colibri@e479104; reference-only links `update = none`) |
| b3fb3b201 | beaconism_completion_regression redeclaration |
| 22b42082e | 37 CI sources recovered as exact blobs (`docs/b282/recovered_ci_sources.tsv`) |
| e072a877d | test_agent_registry designated-init warning; rawr_agent_dispatch `<cstring>` |
| 57a6539ea | model_provenance_regression lvalue argument and reason assertion |
| cdba02aa4 | inspect_concurrent_branches literal ref-name leases |
| a4ddc6fcc | Win32IDE_DebugWatchFormat incomplete type (C2027) |
| 0481c1a42 | Win32IDE_DAPServer notify* declarations (C2039/C3861) |
| 3ac3383d3 | CodeQL: least-privilege `permissions:` in 32 workflows (57 alerts) |
| 6e1c0f1a8 | Tiled FlashAttention-2 AVX2 kernel and correctness gate |
| 0eabcb900 | residency_manager C3493; release-integrity Write-Host capture |
| f308e60a8 | secured_path compares against a canonical root (8.3 / symlinked TEMP) |
| e58aee1d7 | native IDE workflows and product-tests install the Vulkan SDK, ENABLE_VULKAN=ON |
| 50f8e0b42 | InputSanitizer: `~` rejected only at a component start (8.3 short names) |
| f58a2d040 | test-summary: dispatch-only suites are NOT_RUN, never PASS |
| d0d3b2014 | per-file source audit treats gitlinks as present |
| cb2acade6 | snap_process_guard: working set of the target, not the guard; valid GetProcessTimes outputs; handle closed on PID reuse (compiler-warnings /WX) |
| 8d85ed710 | UTF-8 streaming sanitizer drains decidable bytes and fails fast on impossible prefixes; local-30b-cert Vulkan SDK |
| 600f7446c | STARTUP.ps1 `PositionalBinding=$false` (forwarded args had been bound as BuildDir/Configuration); contract test captures child stderr |
| d34c973b2 | Fail-closed extension bridges restored over the 74eaefb26 fake-success versions, which also had an unused `windows.h`; bridge smoke, integrated fixture and contract script recovered |
| 4c52b79a8 | STARTUP.ps1 default BuildDir resolved after binding (PS 5.1 empty `$PSScriptRoot` in param default) |

Cancelled superseded queued PR #258 runs: `docs/b282/ci_cancelled_superseded_pr258_runs.tsv`.
177 runs were cancelled (HTTP 202). 10 returned 409 because they had already started or finished.

CodeQL: 59 alerts. 57 `actions/missing-workflow-permissions` alerts are real and fixed. 2 `js/xss-through-dom` alerts in
`Cursor_Source_Extracted/electron_source_app/extensions/media-preview/media/{imagePreview.js:314,videoPreview.js:32}`
are false positives. That code is unmodified upstream VS Code: it assigns a CSP-restricted webview URI from the
extension-host-written `data-settings` attribute to `img/video.src`, with no HTML parsing, and neither file is built or
shipped. Neither alert was dismissed or suppressed.

Still unrecovered (B283 or later; not counted as PASS):
- `~dev/rawrxd/src/core/command_registry.cpp` and `.h`: the two CI tests need different historical versions, and the current version includes `windows.h`.
- `tools/ci/test_extension_contract.py` truthfully FAILS: 6 failures and 2 errors against the QuickJS host and Win32IDE_AgenticBridge sources.
- `smoke_js_extension_bridge.py` (unload callback invariant), extension_policy_gates cases 27/41/44, extension_extract_policy.hpp, the test_agent_registry duplicate alias, and the rawr_agent_dispatch unused parameter.
- `tests/thermal`, `cmake/MASMCompiler.cmake` (clang-cl ASM), the HexMag `ide_window.h` chain, and the Copilot-instructions targets (RawrXD-QtShell, self_test_gate, quant_utils).
