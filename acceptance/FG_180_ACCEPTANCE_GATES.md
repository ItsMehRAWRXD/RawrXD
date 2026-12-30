# FG_180 — RawrXD Master Production Acceptance Gates

**Authoritative commit:** `6046a184a84e3c59d9d4217eb17b4ab5df19718b` (short `6046a184`)
**Working branch:** `codex/reap-production-closure`
**Build authority:** `CMakeLists.txt` (root, project `RawrXD-ModelLoader v1.0.13`)
**Shared execution fabric:** HexMag MoE V2 (`src/hexmag/hexmag_moe.asm` + `src/hexmag/hx_expert_abi.h`)
**Environment note:** This shell is Linux-hosted; Windows x64 MASM (`ml64`), the Windows SDK, MASM
kernel sources, and the physical AMD Radeon AI PRO R9700 are unavailable here. Windows-native
and physical-GPU gates are therefore marked `UNVERIFIED` with an honest blocker, not fabricated
as passed.

---

## Structure

- **18 engineering domains**, **10 gates each** = **180 gates** (`FG001`–`FG180`).
- **6 batches of 30 gates** (the accepted regrouping of the 18 domains).
- Every gate carries: capability, source implementation & ownership, current verified status,
  missing functionality, required changes, executable acceptance criteria, positive and negative
  regression tests, required runtime evidence, dependencies & blockers, and production
  certification status.
- Acceptance levels: `L0` documented … `L10` production-certified.

## Certification law (fail-closed)

```
HANDOFF_TO_AGENT != DONE
SOURCE_WIRED != RUNTIME_REACHED != TOKEN_SURVIVED != PERFORMANCE_PASS
NOT_RUN != PASS
COMPILE_PASS != LINK_PASS
RUNTIME_REACHED != FUNCTIONALLY_VERIFIED
COMMIT_PUSHED != CERTIFIED
```

A gate is `CERTIFIED` only when its production execution path satisfies its defined acceptance
criteria with executable evidence. Documentation, stubs, compilation alone, or agent claims do
not substitute.

---

## Batch 1 — Foundation closure (FG001–FG030)

### Domain 01 — Application lifecycle (FG001–FG010)

**FG001 — Process startup and graceful shutdown**
- Capability: RawrXD executable starts, initializes subsystems, and exits cleanly returning 0.
- Source/ownership: `src/rawrxd_cli_main.c`, `src/rawrxd.h`, entry point `WinMain`/`main`.
- Status: L1 implemented (entry point exists); startup/shutdown sequence not end-to-end verified.
- Missing: controlled shutdown that releases GPU, RAMF, and agent sessions; exit-code contract.
- Required changes: wire shutdown into `AgenticIDE` destructor / `rawrxd_core` teardown; record
  process start/stop events with PID, executable hash, source commit.
- Acceptance: executable launches, reaches `main`/`WinMain`, returns exit code 0 on `quit`;
  no leaked handles (process, GPU, memory-mapped file).
- Positive test: launch `RawrXD.exe`, send `WM_CLOSE`, confirm exit 0 and handle count returns
  to baseline.
- Negative test: launch with missing mandatory DLL → nonzero exit, error logged, no crash.
- Evidence: process start/stop log (PID, EXE hash, commit, start/stop time, exit code).
- Blockers: none (CPU-only).
- Certification: L2 (compiles/link). **UNVERIFIED** runtime on this shell.

**FG002 — Component initialization order and dependency resolution**
- Capability: subsystems initialize in dependency order (model loader → inference → agent → UI).
- Source/ownership: `src/agentic_engine.cpp`, `src/agent/auto_bootstrap.cpp`, `src/deep2/Deep2Engine.cpp`.
- Status: L1 implemented; order implicit, not declared/verified.
- Missing: explicit dependency graph with failure isolation per component.
- Required changes: introduce `SubsystemRegistry` init order; log each component init result.
- Acceptance: each subsystem reports init success/failure; failure of non-critical component does
  not abort startup.
- Positive test: start with all deps present → all subsystems init; log shows order.
- Negative test: remove optional GPU backend → startup continues, GPU domain marked unavailable.
- Evidence: init-order log with per-component status and timestamps.
- Blockers: none.
- Certification: L2 implemented; **UNVERIFIED** runtime.

**FG003 — Single-instance enforcement**
- Capability: only one RawrXD instance runs per user/session; second launch activates existing.
- Source/ownership: `src/rawrxd_core.c`, Win32 mutex/named object.
- Status: L0 documented; no enforcement found in source.
- Missing: named mutex + HWND activation protocol.
- Required changes: create named mutex `RawrXD_SingleInstance_<session>`; on second launch,
  post activation message to existing window and exit 0.
- Acceptance: second `RawrXD.exe` launch does not create a new process window; exits 0.
- Positive test: launch twice → one window, second process exits 0.
- Negative test: none required.
- Evidence: process list snapshot; mutex creation log.
- Blockers: none.
- Certification: L0.

**FG004 — Crash handling and minidump capture**
- Capability: unhandled exceptions produce a minidump with exception context, not silent abort.
- Source/ownership: `src/agent/agentic_failure_detector.cpp`, `src/watchdog_service.cpp`.
- Status: L1 implemented (`watchdog_service.cpp`, `sentinel_watchdog.cpp`).
- Missing: minidump capture path wired to `SetUnhandledExceptionFilter`; minidump written to
  `~dev/rawrxd/evidence`.
- Required changes: install SEH filter; on crash, write minidump + thread context + last breadcrumb.
- Acceptance: deliberate access violation produces a readable `.dmp` + `.txt` context in evidence.
- Positive test: trigger `NULL` deref → minidump file created with exception record.
- Negative test: none required.
- Evidence: minidump file + context text; evidence-dir listing.
- Blockers: none.
- Certification: L1.

**FG005 — Update/version reporting**
- Capability: product reports version (semver + commit) and build configuration.
- Source/ownership: `src/rawrxd_version.cpp`, `CMakeLists.txt` `project(... VERSION ...)`.
- Status: L1 implemented (`rawrxd_version.cpp`, `Version.hpp`); commit not embedded at build.
- Missing: embed `SOURCE_COMMIT` into version string via CMake configure.
- Required changes: `configure_file` to inject commit hash; expose `--version`.
- Acceptance: `RawrXD.exe --version` prints `RawrXD v3.0 (commit 6046a184, Release)`.
- Positive test: run `--version` → expected output.
- Negative test: none required.
- Evidence: stdout capture of `--version`.
- Blockers: none.
- Certification: L1.

**FG006 — Portable path handling (no developer-specific paths)**
- Capability: install/relocatable; all paths relative to executable or user data dir.
- Source/ownership: `src/rawrxd_core.c`, `src/settings_persistence.cpp`.
- Status: L0; hardcoded `G:/...`, `E:/...`, `C:/...` paths found in CMake/test code.
- Missing: path abstraction resolving at runtime from module location.
- Required changes: replace hardcoded absolute paths with `GetModuleFileName`-relative + `FOLDERID_RoamingAppData`.
- Acceptance: copied folder runs on a drive other than the build drive; no `G:/` or `E:/` in product code.
- Positive test: run from `X:\copy\RawrXD.exe` → starts.
- Negative test: grep source for `G:/`/`E:/` in product (non-test) code → zero matches.
- Evidence: path-resolution unit test; grep result.
- Blockers: test fixtures still use hardcoded paths (acceptable if clearly test-only).
- Certification: L0.

**FG007 — Offline operation**
- Capability: core workflows (open file, edit, local inference) work without network.
- Source/ownership: `src/cloud_api_client.cpp`, `src/ai_integration_hub.cpp`.
- Status: L0; cloud client present but offline gating not enforced.
- Missing: offline mode flag that short-circuits all network calls.
- Required changes: add `IsOffline()` guard; cache models locally; disable cloud login UI.
- Acceptance: with network disabled, IDE opens a local file and runs local inference.
- Positive test: block loopback/network → open local file, generate from local GGUF.
- Negative test: none required.
- Evidence: network-traffic capture showing zero outbound; local inference output.
- Blockers: none.
- Certification: L0.

**FG008 — Recover interrupted work**
- Capability: after crash/power loss, workspace and unsaved edits are restored on restart.
- Source/ownership: `src/agent/rollback.cpp`, `src/rawrxd_state_mmf.cpp`, RAMF.
- Status: L1 implemented (`rollback.cpp`, `rawrxd_state_mmf.cpp` exist); rollback not exercised.
- Missing: journal-backed auto-save + restore-on-startup.
- Required changes: journal open files to RAMF/mmf; on startup, detect incomplete journal and offer restore.
- Acceptance: kill process mid-edit → restart offers to restore the exact buffer state.
- Positive test: edit file, kill -9, restart, confirm restore dialog + content.
- Negative test: corrupt journal → startup still succeeds, journal discarded safely.
- Evidence: journal file; restore dialog screenshot/log; restored buffer hash matches.
- Blockers: RAMF transactional publish not yet certified (see FG151).
- Certification: L1 implemented; **UNVERIFIED**.

**FG009 — Resource leak absence over a workday simulation**
- Capability: no progressive growth in handles, GPU memory, or RSS over repeated open/edit/generate cycles.
- Source/ownership: `src/thread_pool.cpp`, `src/sentinel_watchdog.cpp`, Deep2 residency.
- Status: L0; watchdog exists but no leak test harness.
- Missing: sustained soak test + telemetry counters for handle/GPU/RSS.
- Required changes: add telemetry counters; run 100-cycle soak; assert monotonic non-growth.
- Acceptance: 100 open/close/generate cycles → handle count and RSS within 5% of baseline.
- Positive test: soak script → metrics within bound.
- Negative test: deliberately leak a handle in one path → test detects and fails.
- Evidence: soak telemetry log (handle/RSS/GPU vs cycle).
- Blockers: requires Windows process API; **UNVERIFIED** here.
- Certification: L0.

**FG010 — Installer / clean-install acceptance**
- Capability: product installs on a machine without dev tools and runs.
- Source/ownership: packaging (not in repo); `Deploy-And-Deploy-Production.ps1`.
- Status: L0; no installer project.
- Missing: WiX/MSI or xcopy package; dependency manifest (Vulkan, CRT).
- Required changes: produce xcopy package + `verify-64bit-dependencies.ps1`; test on clean VM.
- Acceptance: fresh Windows VM with only runtime VC++ redist + Vulkan RT runs RawrXD.
- Positive test: install package on clean VM → launch + open file.
- Negative test: none required.
- Evidence: VM install log; launch screenshot/log.
- Blockers: no Windows VM in this shell; **UNVERIFIED**.
- Certification: L0.

### Domain 02 — Native editor (FG011–FG020)

**FG011 — Open an unfamiliar large source file without freezing**
- Capability: open file >50 MB; editor stays responsive (<100 ms frame).
- Source/ownership: `src/agentic_ide.cpp`, `src/RichEditEditorEngine.cpp`, `src/webview2/WebView2Container.cpp`.
- Status: L1 implemented; `RichEditEditorEngine.cpp` present; Qt bindings exist (`agentic_ide_main.cpp` uses QMainWindow — contradicts "native Win32").
- Missing: streaming/partial-load for large files; verify no Qt dependency in product path.
- Required changes: implement virtual scroll + streaming load; remove/isolate Qt from product main path.
- Acceptance: open 100 MB file → first view renders <100 ms; typing responsive.
- Positive test: open generated 100 MB file → measure time-to-first-frame.
- Negative test: open 500 MB file → no hang (>5 s), graceful degradation.
- Evidence: timing log; memory profile during open.
- Blockers: Qt dependency in `agentic_ide_main.cpp` conflicts with native Win32 claim.
- Certification: L1.

**FG012 — Edit and render correctly (syntax-aware)**
- Capability: text insertion/deletion; correct caret and line rendering; syntax highlight.
- Source/ownership: `src/RichEditEditorEngine.cpp`, `src/agentic_text_edit.cpp`.
- Status: L1 implemented.
- Missing: round-trip integrity test (text in == text out after edits).
- Required changes: add `test_editor_roundtrip.cpp`; exercise 10k random edits.
- Acceptance: after N random edits, buffer content equals expected; caret position valid.
- Positive test: scripted edits → final buffer matches reference.
- Negative test: invalid UTF-8 input → no crash, replacement char or rejection.
- Evidence: roundtrip test log; final-buffer hash.
- Blockers: none.
- Certification: L2 (builds). **UNVERIFIED** runtime.

**FG013 — Navigation: go-to-definition / find-references**
- Capability: symbol index resolves definitions and references across files.
- Source/ownership: `src/symbol_index_impl.cpp`, `src/symbol_table.cpp`, `src/semantic_search_impl.cpp`.
- Status: L1 implemented (`symbol_index_impl.cpp`, `semantic_search_impl.cpp`).
- Missing: index rebuild on save; cross-file reference accuracy test.
- Required changes: wire file-save → index update; `test_symbol_resolution.cpp`.
- Acceptance: open 2-file project; go-to-def on symbol → jumps to correct line/file.
- Positive test: known symbol in `src/deep2/Deep2Engine.h` → resolves.
- Negative test: undefined symbol → "not found" (no crash).
- Evidence: resolution log (symbol → file:line).
- Blockers: none.
- Certification: L2.

**FG014 — Multiple open files / tabs**
- Capability: open and switch between N files; each retains scroll/caret.
- Source/ownership: `src/agentic_ide.cpp`, `src/view_state.hpp`, `src/workspace_model.cpp`.
- Status: L1 implemented (`view_state.hpp`, `workspace_model.cpp`).
- Missing: tab state persistence and restore.
- Required changes: persist tab list + view state to RAMF; restore on startup.
- Acceptance: open 3 files, switch, close IDE, reopen → 3 tabs restored with scroll.
- Positive test: sequence → state matches.
- Negative test: corrupt tab state → startup succeeds, empty tab list.
- Evidence: restored-tab log; view-state hash.
- Blockers: RAMF persistence not certified (FG151).
- Certification: L1.

**FG015 — Undo/redo**
- Capability: full undo/redo history per buffer.
- Source/ownership: `src/agentic_text_edit.cpp`, `src/transaction_journal.cpp`.
- Status: L1 implemented (`transaction_journal.cpp`).
- Missing: undo-limit and cross-buffer isolation test.
- Required changes: cap history; test 100 edits → undo restores original.
- Acceptance: 100 edits → 100 undoes → buffer identical to original.
- Positive test: scripted edit/undo → match.
- Negative test: undo past empty → no-op, no crash.
- Evidence: before/after buffer hash.
- Blockers: none.
- Certification: L2.

**FG016 — Find/replace across buffer**
- Capability: find text; replace all; highlight matches.
- Source/ownership: `src/agentic_text_edit.cpp`, `src/semantic_search_impl.cpp`.
- Status: L1 implemented.
- Missing: regex + case-sensitivity options tested.
- Required changes: add `test_find_replace.cpp`.
- Acceptance: replace "foo"→"bar" in buffer → count of "foo" becomes 0, "bar" count increases.
- Positive test: scripted find/replace → counts correct.
- Negative test: pattern not found → "0 matches", no crash.
- Evidence: match-count log.
- Blockers: none.
- Certification: L2.

**FG017 — Large file scroll performance**
- Capability: scroll a 50 MB file without frame drops.
- Source/ownership: `src/RichEditEditorEngine.cpp`.
- Status: L0; streaming not implemented.
- Missing: virtual line provider; visible-range-only rendering.
- Required changes: implement line virtualization; measure frames-per-second while scrolling.
- Acceptance: scroll 10k lines → FPS ≥ 30, frame time ≤ 33 ms.
- Positive test: automated scroll → FPS log.
- Negative test: none required.
- Evidence: FPS telemetry log.
- Blockers: requires Windows message pump; **UNVERIFIED**.
- Certification: L0.

**FG018 — Editor theming / fonts**
- Capability: change font size and theme; applied immediately.
- Source/ownership: `src/agentic_ide.cpp`, styles.
- Status: L0; `styles/` dir present but not wired.
- Missing: theme selector + `WM_SETTINGCHANGE` response.
- Required changes: load theme JSON; apply to RichEdit; expose in settings.
- Acceptance: switch theme → background/text colors change without restart.
- Positive test: toggle dark↔light → color values change.
- Negative test: invalid theme file → fallback to default, no crash.
- Evidence: theme-apply log; color samples.
- Blockers: none.
- Certification: L0.

**FG019 — IME / Unicode input**
- Capability: CJK and other Unicode input via IME works.
- Source/ownership: `src/RichEditEditorEngine.cpp`, Win32 `ImmGetContext`.
- Status: L0.
- Missing: IME composition handling tested.
- Required changes: handle `WM_IME_COMPOSITION`; test UTF-8 round-trip.
- Acceptance: input Japanese text → buffer contains correct UTF-8; caret follows composition.
- Positive test: IME input → correct code points.
- Negative test: none required.
- Evidence: buffer hex dump before/after.
- Blockers: requires Windows IME; **UNVERIFIED**.
- Certification: L0.

**FG020 — Print / export to PDF**
- Capability: print current buffer or export PDF.
- Source/ownership: not found; optional feature.
- Status: L0; no print implementation.
- Missing: print dialog + GDI/PDF export.
- Required changes: add `File → Print` using GDI `PrintDlg` + `DC`; optional PDF via external lib.
- Acceptance: print buffer to default printer → spool job succeeds.
- Positive test: send to printer → `StartDoc`/`EndDoc` success.
- Negative test: no printer installed → graceful "no printer" message, no crash.
- Evidence: print spool log.
- Blockers: requires printer spooler; **UNVERIFIED**.
- Certification: L0.

### Domain 03 — Workspace management (FG021–FG030)

**FG021 — Open a workspace (folder) and index contents**
- Capability: open folder; enumerate files; build symbol index.
- Source/ownership: `src/workspace_model.cpp`, `src/file_browser.cpp`, `src/symbol_index_impl.cpp`.
- Status: L1 implemented.
- Missing: index progress + cancellation for large repos.
- Required changes: `IndexWorkspace(folder)` with progress callback + cancel token.
- Acceptance: open repo root → index starts, completes, symbol count > 0; cancel stops indexing.
- Positive test: open `F:\rawrxd` → index completes.
- Negative test: cancel mid-index → indexing stops within 1 s.
- Evidence: index progress log; cancel latency.
- Blockers: none.
- Certification: L2.

**FG022 — Workspace switch without restart**
- Capability: close workspace A, open workspace B; no state bleed.
- Source/ownership: `src/workspace_model.cpp`, `src/UnifiedSessionState.cpp`.
- Status: L1 implemented (`UnifiedSessionState.cpp`).
- Missing: explicit teardown of prior workspace index/session.
- Required changes: `CloseWorkspace()` releases index, symbols, session state; verify no bleed.
- Acceptance: open A, open B → B's symbols only; A's symbols not present.
- Positive test: switch A→B→A → each correct.
- Negative test: open B while A has unsaved changes → prompt to save/discard.
- Evidence: symbol-set log per workspace.
- Blockers: none.
- Certification: L1.

**FG023 — Recent-workspace list**
- Capability: `File → Recent` lists last N workspaces; opening one works.
- Source/ownership: `src/settings_persistence.cpp`.
- Status: L0.
- Missing: persistence of recent list; validation that path still exists.
- Required changes: store recent list in settings JSON; validate existence before offering.
- Acceptance: open workspace → appears in Recent; reopen from Recent → loads.
- Positive test: open A → Recent contains A; click A → loads.
- Negative test: deleted workspace in list → greyed/removed, no crash.
- Evidence: settings JSON; Recent-menu log.
- Blockers: none.
- Certification: L0.

**FG024 — File watcher / external change detection**
- Capability: if an open file changes on disk, IDE prompts reload.
- Source/ownership: `src/file_browser.cpp`, `src/file_manager.cpp`.
- Status: L0.
- Missing: `ReadDirectoryChangesW` watcher + reload prompt.
- Required changes: watch open files; on change, show reload prompt with diff preview.
- Acceptance: modify open file externally → reload prompt appears; reload updates buffer.
- Positive test: touch file → prompt → reload → buffer matches disk.
- Negative test: delete file → "file missing" prompt, no crash.
- Evidence: watcher event log; reload prompt log.
- Blockers: requires Windows file-system events; **UNVERIFIED**.
- Certification: L0.

**FG025 — Project / build configuration per workspace**
- Capability: workspace stores build config (target, toolchain, output dir).
- Source/ownership: `src/settings_persistence.cpp`, `src/ci_cd_settings.cpp`.
- Status: L1 implemented (`ci_cd_settings.cpp`).
- Missing: per-workspace config file (`.rawrxd/workspace.json`).
- Required changes: read/write workspace config; apply to build targets.
- Acceptance: set output dir in workspace → build uses it.
- Positive test: change output dir → build artifact appears there.
- Negative test: invalid config → fallback defaults, warning logged.
- Evidence: workspace config JSON; build output path.
- Blockers: none.
- Certification: L1.

**FG026 — Workspace search (symbol + text)**
- Capability: search symbols and text across workspace; results ranked.
- Source/ownership: `src/semantic_search_impl.cpp`, `src/vector_index.cpp`.
- Status: L1 implemented (`vector_index.cpp`, `semantic_search_impl.cpp`).
- Missing: fuzzy + regex search tested; result ranking.
- Required changes: `test_workspace_search.cpp`; rank by frequency/recency.
- Acceptance: search "Deep2Engine" → returns definition file top-ranked.
- Positive test: known symbol → top result correct.
- Negative test: nonexistent symbol → empty result, no crash.
- Evidence: search result log with ranks.
- Blockers: none.
- Certification: L2.

**FG027 — Exclude / ignore files (.rawrxdignore)**
- Capability: honor ignore patterns for indexing/search.
- Source/ownership: `src/file_browser.cpp`, `src/symbol_index_impl.cpp`.
- Status: L0.
- Missing: ignore-parser; skip `.git`, `bin`, `node_modules`.
- Required changes: parse `.rawrxdignore` (gitignore-like); skip matching paths.
- Acceptance: add `bin/` to ignore → `bin/*.obj` not indexed.
- Positive test: ignored file absent from index.
- Negative test: non-ignored file present.
- Evidence: index file list; ignore log.
- Blockers: none.
- Certification: L0.

**FG028 — Workspace save / open session**
- Capability: save open files + layout as session; reopen restores.
- Source/ownership: `src/view_state.hpp`, `src/UnifiedSessionState.cpp`, RAMF.
- Status: L1 implemented (`UnifiedSessionState.cpp`).
- Missing: session file format + restore validation.
- Required changes: `SessionSave/SessionLoad` to `.rawrxdsession`; verify restore.
- Acceptance: save session with 2 files open → reopen → same 2 files + layout.
- Positive test: save→reopen → state matches.
- Negative test: corrupt session file → startup succeeds, empty session.
- Evidence: session file; restored-state hash.
- Blockers: RAMF persistence not certified (FG151).
- Certification: L1.

**FG029 — Workspace permissions / read-only mode**
- Capability: open read-only workspace; edits rejected.
- Source/ownership: `src/workspace_model.cpp`, `src/agentic_text_edit.cpp`.
- Status: L0.
- Missing: read-only flag checked on every edit.
- Required changes: `Workspace.IsReadOnly`; gate `TextEdit::applyEdit`.
- Acceptance: open read-only folder → edit attempt → denied, no write.
- Positive test: read-only → edit rejected.
- Negative test: read-write → edit allowed.
- Evidence: edit-allow/deny log.
- Blockers: none.
- Certification: L0.

**FG030 — Workspace close releases all handles**
- Capability: closing workspace closes file handles, index, GPU contexts.
- Source/ownership: `src/workspace_model.cpp`, Deep2 residency, `rollback.cpp`.
- Status: L1 implemented; release not verified.
- Missing: handle-count assertion on close.
- Required changes: on `CloseWorkspace`, assert handle count returns to baseline.
- Acceptance: open/close workspace 10× → handle count stable.
- Positive test: loop open/close → handle delta ≈ 0.
- Negative test: none required.
- Evidence: handle-count log.
- Blockers: none.
- Certification: L2.

---

## Batch 2 — Professional IDE closure (FG031–FG060)

### Domain 04 — IDE user interface (FG031–FG040)

**FG031 — Main window creates and shows**
- Capability: `RawrXD-Win32IDE` window appears with menu, sidebar, editor area.
- Source/ownership: `~dev/rawrxd/CMakeLists.txt` target `RawrXD-Win32IDE`; `src/agentic_ide.cpp` (`QMainWindow` — Qt, not native Win32).
- Status: L1 implemented; uses Qt (`QMainWindow`), contradicts native Win32 claim.
- Missing: native Win32 window procedure; remove Qt from product shell.
- Required changes: implement `WinMain` + `CreateWindowEx` + `WndProc`; replace `QMainWindow`.
- Acceptance: launch → visible window with title "RawrXD"; no Qt DLL dependency.
- Positive test: `FindWindow` finds RawrXD window; `dumpbin /imports` shows no Qt5*.
- Negative test: none required.
- Evidence: window-handle log; import dependency list.
- Blockers: Qt dependency; Windows-only; **UNVERIFIED**.
- Certification: L1 implemented; **BLOCKED** (Qt vs native Win32 conflict).

**FG032 — Menu bar and command dispatch**
- Capability: File/Edit/View/Tools menus dispatch to handlers.
- Source/ownership: `src/agentic_ide.cpp`, `src/slash_command_dag.cpp`, `src/unified_command_dispatch.cpp`.
- Status: L1 implemented (`slash_command_dag.cpp`, `unified_command_dispatch.cpp`).
- Missing: menu-item → command-id mapping verified; all menu items have targets.
- Required changes: audit menu resource; ensure each item maps to a registered command.
- Acceptance: click each menu item → corresponding command executes (or shows "not implemented").
- Positive test: invoke all menu commands → no crash, each handled.
- Negative test: disabled menu item → greyed, not invocable.
- Evidence: command-dispatch log (item → result).
- Blockers: none.
- Certification: L2.

**FG033 — Sidebar / tool panels**
- Capability: toggle panels (explorer, output, agent chat) on/off.
- Source/ownership: `src/agentic_ide.cpp`, `src/agentic_observability.cpp`.
- Status: L1 implemented.
- Missing: panel state persisted; toggle shortcuts.
- Required changes: save panel visibility in view state; bind Ctrl+ shortcuts.
- Acceptance: toggle explorer → hides/shows; state survives restart.
- Positive test: toggle → visibility flips; restart restores.
- Negative test: none required.
- Evidence: panel-visibility log.
- Blockers: none.
- Certification: L1.

**FG034 — Status bar (readiness, model, GPU)**
- Capability: status bar shows model loaded, GPU status, line/col.
- Source/ownership: `src/agentic_ide.cpp`, Deep2 residency.
- Status: L0.
- Missing: status-bar control + data binding to Deep2/Genesis.
- Required changes: add status bar; subscribe to model-load / GPU-residency events.
- Acceptance: load model → status bar shows model name; GPU available → "GPU: ready".
- Positive test: load GGUF → status updates.
- Negative test: GPU unavailable → "GPU: unavailable" (no crash).
- Evidence: status-bar text log.
- Blockers: none.
- Certification: L0.

**FG035 — Notifications / toast**
- Capability: non-modal toast for build/test results.
- Source/ownership: `src/agentic_observability.cpp`, `src/sentinel_watchdog.cpp`.
- Status: L0.
- Missing: toast window + queue.
- Required changes: implement toast window; post build-complete messages.
- Acceptance: build finishes → toast appears with pass/fail; auto-dismisses.
- Positive test: trigger build-complete event → toast shown.
- Negative test: rapid notifications → queue, no overlap/crash.
- Evidence: toast display log.
- Blockers: none.
- Certification: L0.

**FG036 — High DPI / scaling**
- Capability: UI scales correctly at 125%, 150%, 200% DPI.
- Source/ownership: Win32 `CreateWindowEx`; `SetProcessDPIAware`.
- Status: L0.
- Missing: `Per-Monitor DPI Aware` declaration; layout scales.
- Required changes: set DPI awareness; test layout at multiple scale factors.
- Acceptance: at 200% DPI, window and controls render without clipping.
- Positive test: manifest DPIAware → `GetDpiForWindow` returns 192.
- Negative test: none required.
- Evidence: DPI log; layout screenshot.
- Blockers: Windows-only; **UNVERIFIED**.
- Certification: L0.

**FG037 — Accessibility (keyboard navigation)**
- Capability: all major functions reachable via keyboard.
- Source/ownership: `src/agentic_ide.cpp`, accelerator tables.
- Status: L0.
- Missing: accelerator table + `IsDialogMessage` routing.
- Required changes: define accelerators for File/Open, Save, Find, Cancel; verify tab order.
- Acceptance: `Ctrl+O` opens file dialog; `Tab` cycles focus logically.
- Positive test: press accelerators → actions fire.
- Negative test: none required.
- Evidence: accelerator-table resource; focus-order log.
- Blockers: none.
- Certification: L0.

**FG038 — Theme toggle (dark/light)**
- Capability: toggle theme; applied to all panels.
- Source/ownership: `src/agentic_ide.cpp`, `styles/`.
- Status: L0 (see FG018).
- Missing: same as FG018.
- Required changes: same as FG018.
- Acceptance: toggle → all panels repaint in new theme.
- Positive test: toggle → color change.
- Negative test: none required.
- Evidence: color log.
- Blockers: none.
- Certification: L0.

**FG039 — Window state persistence (size/position/maximized)**
- Capability: window restores size/position on launch.
- Source/ownership: `src/view_state.hpp`, `src/settings_persistence.cpp`.
- Status: L0.
- Missing: `WINDOWPLACEMENT` save/restore.
- Required changes: save placement on `WM_CLOSE`; restore on `WM_CREATE`.
- Acceptance: resize/move/maximize → restart → same state.
- Positive test: resize → restart → matches.
- Negative test: placement off-screen → clamp to primary monitor.
- Evidence: placement log.
- Blockers: none.
- Certification: L0.

**FG040 — About / license dialog**
- Capability: `Help → About` shows version, license, third-party notices.
- Source/ownership: `src/rawrxd_version.cpp`, `LICENSE`.
- Status: L0.
- Missing: About dialog resource + version string.
- Required changes: dialog resource; pull version from `rawrxd_version.cpp`.
- Acceptance: `Help → About` → dialog shows version + MIT/third-party notices.
- Positive test: open About → version string present.
- Negative test: none required.
- Evidence: About-dialog text capture.
- Blockers: none.
- Certification: L0.

### Domain 05 — Language intelligence (FG041–FG050)

**FG041 — Code completion (LSP or native)**
- Capability: invoke completion; ranked suggestions inserted.
- Source/ownership: `src/semantic_code_intelligence.cpp`, `src/rawrxd_LSPServer.cpp` (EXCLUDE_FROM_ALL).
- Status: L1 implemented (`semantic_code_intelligence.cpp`); LSP server EXCLUDE_FROM_ALL.
- Missing: LSP server built by default; completion latency test.
- Required changes: include `RawrXD_LSPServer` in default build; `test_completion_latency.cpp`.
- Acceptance: type `.` after object → suggestions appear <100 ms.
- Positive test: completion trigger → suggestions list non-empty, fast.
- Negative test: invalid context → empty suggestions, no crash.
- Evidence: latency log; suggestions list.
- Blockers: LSP target EXCLUDE_FROM_ALL.
- Certification: L1.

**FG042 — Diagnostics (errors/warnings inline)**
- Capability: compiler/analysis diagnostics shown inline in editor.
- Source/ownership: `src/static_analysis_engine.cpp`, `src/problem_panel_bridge.cpp`.
- Status: L1 implemented (`static_analysis_engine.cpp`, `problems_panel_bridge.cpp`).
- Missing: diagnostic severity → UI mapping; test with known-bad file.
- Required changes: wire diagnostic output to problems panel; `test_diagnostic_render.cpp`.
- Acceptance: open file with `#error` → inline squiggle + problems list entry.
- Positive test: known-bad file → diagnostic shown at correct line.
- Negative test: clean file → no diagnostics.
- Evidence: diagnostic list (file:line:severity:message).
- Blockers: none.
- Certification: L2.

**FG043 — Hover / symbol info**
- Capability: hover over symbol shows type and documentation.
- Source/ownership: `src/semantic_code_intelligence.cpp`, `src/symbol_table.cpp`.
- Status: L1 implemented.
- Missing: doc comment extraction; hover test.
- Required changes: extract `///` comments; `test_hover.cpp`.
- Acceptance: hover on `Deep2Engine` → shows class signature + doc.
- Positive test: known symbol → info shown.
- Negative test: unknown symbol → "no info", no crash.
- Evidence: hover result log.
- Blockers: none.
- Certification: L2.

**FG044 — Signature help**
- Capability: while typing function call, shows parameter hint.
- Source/ownership: `src/semantic_code_intelligence.cpp`.
- Status: L0.
- Missing: parameter-info trigger on `(`.
- Required changes: detect call expression; show parameter list UI.
- Acceptance: type `func(` → signature hint shown.
- Positive test: known function → parameters shown.
- Negative test: unknown function → no hint, no crash.
- Evidence: signature-hint log.
- Blockers: none.
- Certification: L0.

**FG045 — Rename symbol**
- Capability: rename symbol across workspace; all references updated.
- Source/ownership: `src/symbol_index_impl.cpp`, `src/semantic_delta_tracker.cpp`.
- Status: L1 implemented (`semantic_delta_tracker.cpp`).
- Missing: rename preview + apply; test rename correctness.
- Required changes: `test_rename.cpp`; preview changed files before applying.
- Acceptance: rename `foo`→`bar` → all `foo` references become `bar`; build still passes.
- Positive test: rename → reference count updated; build green.
- Negative test: rename to keyword → rejected.
- Evidence: rename diff log; build result.
- Blockers: none.
- Certification: L2.

**FG046 — Code action / quick fix**
- Capability: lightbulb offers fixes (add include, qualify name).
- Source/ownership: `src/static_analysis_engine.cpp`, `src/safe_refactor_engine.cpp`.
- Status: L1 implemented (`safe_refactor_engine.cpp`).
- Missing: quick-fix registry; test each fix.
- Required changes: register common fixes; `test_code_actions.cpp`.
- Acceptance: unresolved symbol → quick fix "add include" available; applying fixes build.
- Positive test: missing include → fix applies → compiles.
- Negative test: no fix available → no lightbulb.
- Evidence: code-action log; build result.
- Blockers: none.
- Certification: L1.

**FG047 — Refactor: extract method**
- Capability: extract selected lines into a new function.
- Source/ownership: `src/safe_refactor_engine.cpp`, `src/refactor_preview.cpp`.
- Status: L1 implemented.
- Missing: extraction correctness test (behavior preserved).
- Required changes: `test_extract_method.cpp`; compile + run before/after.
- Acceptance: extract block → new function created; call site updated; unit tests pass.
- Positive test: extract → behavior preserved (tests pass).
- Negative test: extract across return boundary → rejected.
- Evidence: before/after test results.
- Blockers: none.
- Certification: L1.

**FG048 — Formatting**
- Capability: format document/selection (clang-format).
- Source/ownership: `.clang-format` present; no formatter invocation found.
- Status: L0.
- Missing: format command + clang-format integration.
- Required changes: invoke `clang-format` on buffer; `test_formatter.cpp`.
- Acceptance: format unindented code → correct indentation.
- Positive test: format → output matches clang-format reference.
- Negative test: malformed code → best-effort, no crash.
- Evidence: before/after buffer hash.
- Blockers: requires clang-format binary; **UNVERIFIED**.
- Certification: L0.

**FG049 — Inlay hints (type / parameter names)**
- Capability: show inline type hints.
- Source/ownership: `src/semantic_code_intelligence.cpp`.
- Status: L0.
- Missing: inlay hint rendering.
- Required changes: render hints at line ends; `test_inlay_hints.cpp`.
- Acceptance: `auto x = f();` → hint `: TypeName` shown.
- Positive test: known type → hint shown.
- Negative test: unknown type → no hint, no crash.
- Evidence: inlay-hint log.
- Blockers: none.
- Certification: L0.

**FG050 — Multi-cursor editing**
- Capability: multiple carets; simultaneous edits.
- Source/ownership: `src/RichEditEditorEngine.cpp`.
- Status: L0.
- Missing: multi-caret support in edit engine.
- Required changes: support multiple selections; `test_multicursor.cpp`.
- Acceptance: 3 carets → typing inserts at all 3.
- Positive test: multi-type → all carets updated.
- Negative test: none required.
- Evidence: caret-positions log.
- Blockers: none.
- Certification: L0.

### Domain 06 — Build and compiler (FG051–FG060)

**FG051 — All mandatory executables build**
- Capability: default CMake build produces every non-EXCLUDE_FROM_ALL executable.
- Source/ownership: `CMakeLists.txt` (root); `~dev/rawrxd/CMakeLists.txt`.
- Status: L1 implemented; 332 targets, many `EXCLUDE_FROM_ALL`.
- Missing: inventory of mandatory vs optional targets; build-all verification.
- Required changes: classify targets; `build_all_tests.bat` runs every mandatory target.
- Acceptance: `cmake --build .` → zero errors for mandatory targets; each produces `.exe`.
- Positive test: build → mandatory `.exe` files present.
- Negative test: break one mandatory source → build fails (expected).
- Evidence: build log; `.exe` inventory.
- Blockers: Windows/MSVC required for MASM targets; **UNVERIFIED** here.
- Certification: L2.

**FG052 — No missing mandatory test executables**
- Capability: every CTest-registered test has a built executable.
- Source/ownership: `tests/CMakeLists.txt`; `smoke_tests.cmake`.
- Status: L0; audit reported 69 failures, majority missing executables.
- Missing: reconcile test registry with built targets.
- Required changes: list registered tests; verify executable exists; fix target generation.
- Acceptance: `ctest -N` count == count of existing test executables.
- Positive test: each registered test resolves to `.exe`.
- Negative test: registered test with no `.exe` → flagged.
- Evidence: test registry vs executable diff.
- Blockers: none (inventory only).
- Certification: L1.

**FG053 — Conditional target audit**
- Capability: `if(EXISTS ...)` targets never silently exclude mandatory components.
- Source/ownership: `CMakeLists.txt` ~44 conditional `add_executable` blocks.
- Status: L0.
- Missing: audit of each condition; mandatory flag.
- Required changes: mark each target `MANDATORY` or `OPTIONAL`; fail build if mandatory source missing.
- Acceptance: removing an optional source doesn't break build; removing mandatory source fails loudly.
- Positive test: delete optional source → build still succeeds.
- Negative test: delete mandatory source → CMake error.
- Evidence: target classification table; build test results.
- Blockers: none.
- Certification: L1.

**FG054 — C++ standard consistent (C++20 per README)**
- Capability: all targets compile as C++20.
- Source/ownership: `CMakeLists.txt` root says `CXX_STANDARD 17`; README says C++20.
- Status: L1; root CMake uses C++17 (contradicts README C++20).
- Missing: reconcile standard; set C++20 everywhere.
- Required changes: set `CMAKE_CXX_STANDARD 20`; audit `/permissive-` and C++20 features.
- Acceptance: all targets compile with `/std:c++20`; no C++17-only fallback.
- Positive test: build with `/std:c++20` → zero errors.
- Negative test: none required.
- Evidence: compile command lines; standard check.
- Blockers: root CMake currently C++17.
- Certification: L1.

**FG055 — MASM assembly builds and links**
- Capability: `.asm` files assemble via `ml64` and link into product.
- Source/ownership: `src/asm/*.asm`, `src/asm/genesis/*.asm`, `FindMASM.cmake`.
- Status: L1 implemented (`FindMASM.cmake`, asm sources present).
- Missing: MASM targets verified to assemble; ABI contract (x64 calling convention).
- Required changes: `test_masm_link.cpp` calls an asm function; verify link.
- Acceptance: `asm_add(2,3)` returns 5; linked into `RawrXD.exe`.
- Positive test: asm function called from C++ → correct result.
- Negative test: none required.
- Evidence: asm obj file; link log; test result.
- Blockers: ml64 unavailable here; **UNVERIFIED**.
- Certification: L1 implemented; **UNVERIFIED**.

**FG056 — Zero-CRT native core builds**
- Capability: zero-CRT executable compiles and links without CRT.
- Source/ownership: `src/SimpleCRT.asm`; audit mentions zero-CRT Genesis core.
- Status: L0; `SimpleCRT.asm` present but not wired to a target.
- Missing: zero-CRT entry point (`WinMainCRTStartup`) and target.
- Required changes: add zero-CRT target; link without `/MD`; verify no CRT imports.
- Acceptance: zero-CRT `.exe` runs; `dumpbin /imports` shows no `msvcrt*`.
- Positive test: build zero-CRT → runs, no CRT imports.
- Negative test: none required.
- Evidence: import list; run log.
- Blockers: ml64/linker Windows-only; **UNVERIFIED**.
- Certification: L0.

**FG057 — Build reproducibility (same source → same binary)**
- Capability: two clean builds produce identical binaries (hash match).
- Source/ownership: build scripts; `__git_add.txt`, `__git_commit.txt`.
- Status: L0.
- Missing: deterministic build flags (`/Zi` off, no timestamps); hash comparison.
- Required changes: remove embedded timestamps; `build_and_compare.ps1`.
- Acceptance: build A hash == build B hash (same source).
- Positive test: double build → SHA256 match.
- Negative test: none required.
- Evidence: two SHA256 hashes.
- Blockers: none (build-only).
- Certification: L1.

**FG058 — Incremental build correctness**
- Capability: touching one source rebuilds only affected targets.
- Source/ownership: CMake dependency scanning.
- Status: L1 (CMake handles this); not verified.
- Missing: incremental build test.
- Required changes: `test_incremental_build.ps1`; touch one file; verify only its target relinks.
- Acceptance: touch `src/foo.cpp` → only `foo` target rebuilds.
- Positive test: touch file → build log shows one compile.
- Negative test: none required.
- Evidence: incremental build log.
- Blockers: none.
- Certification: L2.

**FG059 — Clean build from scratch**
- Capability: `cmake -B build -S . && cmake --build build` succeeds with no pre-existing artifacts.
- Source/ownership: CMake configuration.
- Status: L1 implemented; not run in this shell.
- Missing: clean-build CI step.
- Required changes: add `build_clean.txt` CI gate.
- Acceptance: clean build → zero errors.
- Positive test: clean build → success.
- Negative test: none required.
- Evidence: clean build log.
- Blockers: Windows/MSVC; **UNVERIFIED**.
- Certification: L2.

**FG060 — Build performance acceptable**
- Capability: full build < threshold (e.g., 10 min) on reference hardware.
- Source/ownership: build scripts.
- Status: L0.
- Missing: build timing measurement.
- Required changes: time full build; report `BUILD_ELAPSED_MS`.
- Acceptance: clean build ≤ 600 s on reference hardware.
- Positive test: timed build → within bound.
- Negative test: none required.
- Evidence: build timing log.
- Blockers: hardware-dependent; **UNVERIFIED**.
- Certification: L0.

---

## Batch 3 — Native inference closure (FG061–FG090)

### Domain 09 — Model infrastructure (FG061–FG070)

**FG061 — GGUF model loading and parsing**
- Capability: load `.gguf` file; parse header, metadata, tensors; report tensor list.
- Source/ownership: `src/deep2/GGUFLoader.hpp`, `src/GGUFLoader.cpp` (root CMake), `src/gguf2rom.cpp`.
- Status: L1 implemented (`GGUFLoader.hpp`, `gguf2rom`, `test_gguf_*` tests).
- Missing: bounds-checked parsing for malformed GGUF; tensor-count validation.
- Required changes: `test_gguf_tensor_bounds`, `test_gguf_metadata_bounds` (exist); verify OOB rejection.
- Acceptance: load valid GGUF → tensor list correct; truncated GGUF → error, no crash.
- Positive test: load `phi3-mini-Q2_K.gguf` → tensors enumerated.
- Negative test: truncated GGUF → parse error, no AV.
- Evidence: tensor inventory log; malformed-file error log.
- Blockers: none.
- Certification: L2 (tests exist).

**FG062 — Model inventory and registry**
- Capability: list available models; select active model; store metadata.
- Source/ownership: `src/deep2/ModelRegistry/`, `src/deep2/Modelgenie`, `src/model_registry_test.cpp`.
- Status: L1 implemented (`ModelRegistry`, `model_registry_test.cpp`).
- Missing: registry persistence; scan models directory on startup.
- Required changes: auto-scan `models/`; persist `model_registry.json`.
- Acceptance: `models/` scanned → registry populated; `model_list` command shows entries.
- Positive test: drop GGUF into `models/` → appears in registry.
- Negative test: corrupt GGUF in `models/` → skipped, logged, no crash.
- Evidence: registry JSON; scan log.
- Blockers: none.
- Certification: L1.

**FG063 — Model quantization support (Q4_K, Q8_0, Q2_K)**
- Capability: dequantize Q4_K/Q8_0/Q2_K tensors to FP32 correctly.
- Source/ownership: `src/quant_ops.c`, `src/quant_ops.h`, `src/deep2/Deep2B41PackedDot.cpp` etc.
- Status: L1 implemented (`quant_ops.c`, many quant kernels).
- Missing: per-quantization correctness test vs reference.
- Required changes: `quant_correctness_tests.cpp` (exists) → run for each quantization.
- Acceptance: dequantize known tensor → output matches reference within tolerance.
- Positive test: Q4_K tensor → dequantized values match.
- Negative test: invalid quantization header → rejected.
- Evidence: parity log per quantization.
- Blockers: none.
- Certification: L2.

**FG064 — Model stream / memory-mapped load**
- Capability: memory-map model; pages loaded on demand; no full-file read.
- Source/ownership: `src/streaming_loader.cpp`, `src/streaming_loader.hpp`, `src/rawrxd_model_stream.c`.
- Status: L1 implemented (`streaming_loader.cpp`, `rawrxd_model_stream.c`).
- Missing: eviction policy; test with model larger than RAM.
- Required changes: add LRU eviction; `test_mmap_large_model.cpp`.
- Acceptance: open 8 GB model on 4 GB machine → works via paging; RSS bounded.
- Positive test: large model → RSS < 2 GB during load.
- Negative test: none required.
- Evidence: RSS log during load.
- Blockers: large model file needed; **UNVERIFIED**.
- Certification: L1.

**FG065 — Model hot-swap / reload without restart**
- Capability: swap active model at runtime; session continues.
- Source/ownership: `src/universal_model_hotpatcher.cpp`, `src/universal_model_hotpatcher.h`.
- Status: L1 implemented (`universal_model_hotpatcher.cpp`).
- Missing: atomic swap (no partial model visible); test hot-swap mid-inference.
- Required changes: double-buffer model pointer; atomic swap; `test_hot_swap.cpp`.
- Acceptance: switch model A→B mid-session → next inference uses B; no crash.
- Positive test: load A, infer; load B, infer → outputs differ as expected.
- Negative test: swap to corrupt model → keep A, log error.
- Evidence: model-active log before/after.
- Blockers: none.
- Certification: L1.

**FG066 — Model unload releases memory**
- Capability: unloading model frees GPU/CPU memory fully.
- Source/ownership: Deep2 residency (`Deep2MultiGpuLayerPlan.hpp`, `ElasticResidencyManager.hpp`).
- Status: L1 implemented (residency managers exist).
- Missing: leak assertion after unload.
- Required changes: `test_unload_releases.cpp`; measure GPU/CPU memory before/after.
- Acceptance: load → unload → memory returns to baseline (±2%).
- Positive test: load/unload cycle → memory delta ≈ 0.
- Negative test: none required.
- Evidence: memory log.
- Blockers: GPU memory tools Windows-only; **UNVERIFIED**.
- Certification: L1.

**FG067 — Model integrity / hash verification**
- Capability: verify model file hash matches manifest before load.
- Source/ownership: `acceptance/manifest.json`, `EP18_PROVENANCE_AUDIT_20261212.receipt.txt`.
- Status: L1 implemented (provenance receipts exist).
- Missing: runtime hash check at load time.
- Required changes: compute SHA256 of GGUF; compare to manifest; reject mismatch.
- Acceptance: tampered GGUF → load rejected with hash-mismatch error.
- Positive test: tamper 1 byte → rejected.
- Negative test: valid GGUF → accepted.
- Evidence: hash check log.
- Blockers: none.
- Certification: L1.

**FG068 — Model metadata reporting (context, vocab, architecture)**
- Capability: report model context length, vocab size, architecture, quantization.
- Source/ownership: `src/deep2/Deep2Engine.h`, `test_metadata_parity.cpp`.
- Status: L1 implemented (`test_metadata_parity.cpp`, `Deep2Engine.h`).
- Missing: metadata exposed to IDE UI.
- Required changes: `GetModelMetadata()` API; display in status bar.
- Acceptance: `model_info` command prints context/vocab/arch/quant.
- Positive test: `model_info` → correct fields.
- Negative test: no model loaded → "no model", no crash.
- Evidence: metadata output.
- Blockers: none.
- Certification: L2.

**FG069 — Multiple models resident simultaneously**
- Capability: keep N models loaded; switch without reload.
- Source/ownership: Deep2 ModelRegistry, residency managers.
- Status: L0.
- Missing: multi-model residency with shared cache; eviction among models.
- Required changes: model slots; LRU across models; `test_multi_model_residency.cpp`.
- Acceptance: load 3 models → switch among them without re-reading disk.
- Positive test: A→B→A → second A load faster (cached).
- Negative test: 20 models on small GPU → eviction occurs, no OOM crash.
- Evidence: residency log; hit/miss counts.
- Blockers: GPU memory; **UNVERIFIED**.
- Certification: L0.

**FG070 — Model provenance recording**
- Capability: every loaded model records source path, hash, timestamp, commit.
- Source/ownership: `acceptance/EP18_PROVENANCE_AUDIT_20261212.receipt.txt`, `src/Deep2FleetContract.cpp`.
- Status: L1 implemented (provenance receipt pattern exists).
- Missing: per-load provenance log appended at runtime.
- Required changes: write `provenance.log` on each model load.
- Acceptance: load model → `provenance.log` gains entry with hash+timestamp.
- Positive test: load → log entry present and correct.
- Negative test: none required.
- Evidence: provenance.log entries.
- Blockers: none.
- Certification: L1.

### Domain 10 — Deep2 inference (FG071–FG080)

**FG071 — Single-token generation (CPU)**
- Capability: load model; generate exactly one token; return token ID.
- Source/ownership: `src/deep2/Deep2Engine.cpp`, `tests/test_generate_one_token.cpp`, `tests/test_llama_decode.cpp`.
- Status: L1 implemented (`test_generate_one_token`, `Deep2Engine.cpp`).
- Missing: verified output vs reference; deterministic sampling test.
- Required changes: `test_generate_one_token` run against reference logits.
- Acceptance: generate token from prompt → token ID matches reference within tolerance.
- Positive test: known prompt+seed → expected token.
- Negative test: empty prompt → error, no crash.
- Evidence: generated token + logits log.
- Blockers: model file needed; **UNVERIFIED** runtime here.
- Certification: L2 (harness exists).

**FG072 — Multi-token decode loop (CPU)**
- Capability: autoregressive generation of N tokens; EOS terminates.
- Source/ownership: `tests/test_llama_decode.cpp`, `src/deep2/Sampler.cpp`.
- Status: L1 implemented (`test_llama_decode.cpp`, `Sampler.cpp`).
- Missing: sustained decode test; KV-cache correctness over long sequence.
- Required changes: generate 128 tokens; compare to reference implementation.
- Acceptance: 128-token generation → matches reference token-for-token.
- Positive test: reference prompt → 128 tokens match.
- Negative test: none required.
- Evidence: generated sequence log.
- Blockers: model + reference needed; **UNVERIFIED**.
- Certification: L2.

**FG073 — KV-cache correctness**
- Capability: KV cache stores keys/values; generation with cache equals without.
- Source/ownership: `src/deep2/KVCache.h`, `src/deep2/sovereign_kv_cache.cpp`.
- Status: L1 implemented (`KVCache.h`, `sovereign_kv_cache.cpp`).
- Missing: cache-vs-nocache equivalence test.
- Required changes: generate with cache disabled → identical tokens to cache-enabled.
- Acceptance: cached vs uncached generation → identical output.
- Positive test: same prompt → identical sequences.
- Negative test: corrupt cache → regenerate correctly (no poison).
- Evidence: sequence comparison log.
- Blockers: none.
- Certification: L2.

**FG074 — 24-layer forward pass complete (GPT-OSS)**
- Capability: all 24 layers of GPT-OSS execute (per audit, layers 0–16 reached).
- Source/ownership: `src/deep2/Deep2Engine_GpuForward.cpp`, `src/deep2/transformer_layers_avx512.asm`.
- Status: L1; audit reports 17/24 layers routed on R9700.
- Missing: layers 17–23 execution; full forward pass receipt.
- Required changes: implement remaining layers; run `deep2_gpu_forward_ops_cert`.
- Acceptance: 24-layer forward → all layers executed; output logits produced.
- Positive test: forward pass → layer 23 executed; logits non-NaN.
- Negative test: none required.
- Evidence: per-layer execution log; layer-23 ticket.
- Blockers: R9700 GPU unavailable; layers 17–23 unimplemented/unverified. **UNVERIFIED**.
- Certification: L1 (partial); **BLOCKED** (GPU).

**FG075 — Token delivery (actual generated tokens returned)**
- Capability: generated tokens delivered to caller (not just computed internally).
- Source/ownership: `src/deep2/Deep2Engine.cpp`, `src/deep2/streamer/`.
- Status: L0; audit lists "Complete token delivery: Pending".
- Missing: streaming token callback to IDE.
- Required changes: token callback API; `test_token_delivery.cpp`.
- Acceptance: generate 10 tokens → caller receives all 10 via callback.
- Positive test: callback receives 10 tokens in order.
- Negative test: cancel mid-generation → tokens up to cancel point delivered.
- Evidence: token-delivery log (token ID, timestamp).
- Blockers: GPU/model; **UNVERIFIED**.
- Certification: L0.

**FG076 — Numerical parity vs independent reference**
- Capability: Deep2 logits match independent reference (e.g., ggml/llama.cpp) within tolerance.
- Source/ownership: `tests/quant_correctness_tests.cpp`, `acceptance/EP18_...receipts`.
- Status: L1 implemented (parity receipts exist for R9700 638 records).
- Missing: ongoing parity CI gate; tolerance threshold documented.
- Required changes: `test_parity_oracle.cpp`; CI compares each release.
- Acceptance: max absolute logit diff < 1e-3 vs reference.
- Positive test: known prompt → diff within tolerance.
- Negative test: none required.
- Evidence: parity diff log; receipt EP18_R9700_SEQUENTIAL_638.
- Blockers: reference implementation + GPU; **UNVERIFIED** here.
- Certification: L2 (historical receipt).

**FG077 — Deterministic generation (same seed → same output)**
- Capability: fixed seed + fixed prompt → identical token sequence across runs.
- Source/ownership: `src/deep2/Sampler.cpp`, `src/deep2/Deep2Engine.cpp`.
- Status: L1 implemented; determinism not tested.
- Missing: determinism test harness.
- Required changes: run same prompt twice with same seed; compare sequences.
- Acceptance: two runs → identical token IDs.
- Positive test: same seed twice → identical output.
- Negative test: different seed → different output (expected).
- Evidence: two sequence logs.
- Blockers: none.
- Certification: L2.

**FG078 — Sampling strategies (top-p, top-k, temperature, greedy)**
- Capability: all sampling modes produce valid tokens.
- Source/ownership: `src/deep2/Sampler.cpp`, `TOP_P_SAMPLING_TECHNICAL_GUIDE.md`.
- Status: L1 implemented (`Sampler.cpp`, guide present).
- Missing: per-strategy correctness test.
- Required changes: `test_sampling_strategies.cpp`; verify top-p sums to 1, etc.
- Acceptance: top-p sampling → probabilities sum to 1; greedy → argmax selected.
- Positive test: each strategy → valid token.
- Negative test: temperature=0 → greedy behavior.
- Evidence: sampling log per strategy.
- Blockers: none.
- Certification: L2.

**FG079 — Prompt tokenization correctness**
- Capability: text → token IDs round-trips correctly (detokenize(tokenize(text)) == text).
- Source/ownership: `src/deep2/Tokenizer.cpp`, `src/deep2/Tokenizer.hpp`, `tests/test_chat_template.cpp`.
- Status: L1 implemented (`Tokenizer.cpp`, `test_chat_template.cpp`).
- Missing: round-trip test across vocab edge cases.
- Required changes: `test_tokenizer_roundtrip.cpp`; special characters, emoji, multibyte.
- Acceptance: encode(decode(ids)) == ids for test corpus.
- Positive test: round-trip on 1000 strings → all match.
- Negative test: invalid UTF-8 → replacement or error, no crash.
- Evidence: roundtrip pass/fail log.
- Blockers: none.
- Certification: L2.

**FG080 — Inference cancellation**
- Capability: cancel in-flight generation; stops promptly; clean state.
- Source/ownership: `src/deep2/streamer/`, `src/agent/agentic_failure_detector.cpp`.
- Status: L0; audit lists "Cancel generation: Immediate controlled cancellation" required.
- Missing: cancellation token; stop flag checked in decode loop.
- Required changes: `CancelGeneration()` sets flag; decode loop checks per token.
- Acceptance: start generation; cancel at token 50 → stops within 500 ms; no crash.
- Positive test: cancel → stop latency < 500 ms.
- Negative test: cancel before start → no-op, no crash.
- Evidence: cancel latency log; token count at cancel.
- Blockers: none.
- Certification: L1.

### Domain 11 — GPU and multi-GPU (FG081–FG090)

**FG081 — GPU device enumeration**
- Capability: enumerate Vulkan GPU devices; report name, VRAM, driver.
- Source/ownership: `src/deep2/vulkan_compute.cpp`, `src/deep2/Deep2MultiGpuLayerPlan.hpp`, `src/deep2/Deep2PeerDeviceGroup.hpp`.
- Status: L1 implemented (Vulkan device code present).
- Missing: device enumeration test on multi-GPU system.
- Required changes: `test_gpu_enumerate.cpp`; print device properties.
- Acceptance: `gpu_list` → ≥1 device with name+VRAM.
- Positive test: R9700 present → listed with VRAM.
- Negative test: no GPU → empty list, IDE still runs (CPU fallback).
- Evidence: device enumeration log.
- Blockers: Vulkan SDK + GPU Windows-only; **UNVERIFIED**.
- Certification: L1.

**FG082 — Single-GPU inference**
- Capability: run inference on one GPU; produce tokens.
- Source/ownership: `src/deep2/Deep2Engine_GpuForward.cpp`, `src/deep2/VulkanDevice.cpp`.
- Status: L1 implemented; audit: layers 0–16 reached on R9700.
- Missing: full single-GPU forward + token delivery.
- Required changes: complete layers 17–23; `deep2_gpu_solo_cert`.
- Acceptance: single-GPU forward → tokens delivered.
- Positive test: generate on GPU → tokens returned.
- Negative test: GPU lost mid-run → fallback or safe termination.
- Evidence: GPU-forward receipt; tokens.
- Blockers: R9700 unavailable; **UNVERIFIED**.
- Certification: L1 (partial); **BLOCKED** (GPU).

**FG083 — Multi-GPU layer split (dual GPU)**
- Capability: split model layers across 2 GPUs; correct outputs.
- Source/ownership: `src/deep2/Deep2MultiGpuLayerPlan.hpp`, `src/deep2/Deep2DualGpuRowSplit.cpp`, `src/deep2/Deep2PeerDeviceGroup.hpp`.
- Status: L1 implemented (dual-GPU code present); receipt EP18_R9700 638-record sequential.
- Missing: dual-GPU correctness vs single-GPU reference.
- Required changes: `deep2_multi_gpu_layer_cert`; compare split vs monolithic output.
- Acceptance: dual-GPU output == single-GPU output (within tolerance).
- Positive test: same prompt → identical outputs across configs.
- Negative test: one GPU unavailable → degrade to single-GPU, no crash.
- Evidence: parity log; layer-split map.
- Blockers: 2×R9700 unavailable; **UNVERIFIED**.
- Certification: L1; **BLOCKED** (GPU).

**FG084 — Token delivery on GPU**
- Capability: GPU decode returns actual tokens to caller.
- Source/ownership: `src/deep2/Deep2Engine_GpuForward.cpp`, streamer.
- Status: L0; audit lists "Complete token delivery: Pending".
- Missing: GPU token callback.
- Required changes: `deep2_k2_live_generate_policy_cert`; token callback on GPU path.
- Acceptance: GPU generate → caller receives tokens.
- Positive test: GPU stream → tokens delivered.
- Negative test: cancel → stop.
- Evidence: GPU token-delivery log.
- Blockers: GPU unavailable; **UNVERIFIED**.
- Certification: L0; **BLOCKED** (GPU).

**FG085 — GPU memory residency measurement**
- Capability: measure allocated/resident GPU memory per model.
- Source/ownership: `src/deep2/Deep2MultiGpuLayerPlan.hpp`, `ElasticResidencyManager.hpp`.
- Status: L1 implemented (residency managers).
- Missing: residency telemetry exposed; test measurement accuracy.
- Required changes: report bytes resident; `test_gpu_residency_measure.cpp`.
- Acceptance: model load → residency reported matches allocation.
- Positive test: load 7B Q4 → residency ≈ expected bytes.
- Negative test: unload → residency drops.
- Evidence: residency log.
- Blockers: GPU; **UNVERIFIED**.
- Certification: L1.

**FG086 — GPU device lost / reset recovery**
- Capability: on TDR/device-lost, recover or terminate safely (no hang).
- Source/ownership: `src/deep2/lavapath/GpuDeviceLostReset.cpp`, `tools/deep2_gpu_code31_reset_smoke.cpp`.
- Status: L1 implemented (`GpuDeviceLostReset.cpp`, `deep2_gpu_code31_reset_smoke`).
- Missing: device-lost simulation test.
- Required changes: simulate device lost → verify reset/recovery or clean exit.
- Acceptance: device lost → recovery attempted; if fails, exit with code + log.
- Positive test: TDR simulation → safe termination or recovery.
- Negative test: none required.
- Evidence: device-lost log; exit code.
- Blockers: GPU driver/TDR; **UNVERIFIED**.
- Certification: L1.

**FG087 — No GPU memory leaks**
- Capability: GPU allocations freed after inference session.
- Source/ownership: `src/deep2/VulkanDeviceAllocator.cpp`, `ElasticResidencyManager.hpp`.
- Status: L1 implemented (allocator exists).
- Missing: leak test (alloc/free balance).
- Required changes: `test_gpu_no_leak.cpp`; allocate/free cycle; assert delta ≈ 0.
- Acceptance: 10 alloc/free cycles → GPU memory delta < 1%.
- Positive test: cycle → delta within bound.
- Negative test: deliberate leak → test detects.
- Evidence: GPU memory log.
- Blockers: GPU; **UNVERIFIED**.
- Certification: L1.

**FG088 — Vulkan compute shader execution**
- Capability: GLSL SPIR-V compute shader dispatches; result correct.
- Source/ownership: `src/deep2/shaders/`, `src/deep2/vulkan_compute.cpp`.
- Status: L1 implemented (shaders dir, vulkan_compute.cpp).
- Missing: shader compile + dispatch test.
- Required changes: `vulkan_compute_diagnostic` target (exists) → run; verify output.
- Acceptance: dispatch GEMM shader → output matches CPU reference.
- Positive test: shader GEMM == CPU GEMM.
- Negative test: none required.
- Evidence: shader dispatch log; output comparison.
- Blockers: Vulkan + GPU; **UNVERIFIED**.
- Certification: L2 (target exists).

**FG089 — GPU-CPU synchronization / fence**
- Capability: CPU waits for GPU completion; fence `VK_SUCCESS`.
- Source/ownership: `src/deep2/VulkanDevice.cpp`, receipt EP18 fence `FENCE_WAIT_RESULT=VK_SUCCESS`.
- Status: L1 implemented (receipt shows fence success).
- Missing: continuous fence monitoring.
- Required changes: log fence result per dispatch; `test_fence_success.cpp`.
- Acceptance: every GPU dispatch → fence `VK_SUCCESS`.
- Positive test: N dispatches → all `VK_SUCCESS`.
- Negative test: none required.
- Evidence: fence-result log.
- Blockers: GPU; **UNVERIFIED**.
- Certification: L2 (receipt evidence).

**FG090 — Multi-GPU heterogeneous scheduling**
- Capability: route layers to appropriate GPU (e.g., faster GPU gets more layers).
- Source/ownership: `src/deep2/Deep2MultiGpuLayerPlan.hpp`, `Deep2DualGpuBalancer.cpp`.
- Status: L1 implemented (`Deep2DualGpuBalancer.cpp`).
- Missing: scheduling policy test; verify faster GPU utilized more.
- Required changes: `test_hetero_schedule.cpp`; measure layer distribution.
- Acceptance: layer count on fast GPU ≥ slow GPU.
- Positive test: distribution matches capability.
- Negative test: one GPU slow → it gets fewer layers.
- Evidence: layer-assignment log.
- Blockers: 2 GPUs; **UNVERIFIED**.
- Certification: L1.

---

## Batch 4 — Engineering workflow closure (FG091–FG120)

### Domain 07 — Terminal and debugger (FG091–FG100)

**FG091 — Integrated terminal launches**
- Capability: open terminal pane; shell prompt responsive.
- Source/ownership: `src/pty_terminal.hpp`, `src/sandboxed_terminal_test.cpp`.
- Status: L1 implemented (`pty_terminal.hpp`, `sandboxed_terminal_test.cpp`).
- Missing: pty creation + shell spawn verified.
- Required changes: `test_terminal_spawn.cpp`; spawn `cmd.exe`/`pwsh`; read output.
- Acceptance: terminal opens; `echo hi` → "hi" displayed.
- Positive test: spawn shell → output captured.
- Negative test: shell missing → error shown, no crash.
- Evidence: terminal I/O log.
- Blockers: Windows pty; **UNVERIFIED**.
- Certification: L1.

**FG092 — Terminal command execution**
- Capability: run build/test commands from terminal; output streamed.
- Source/ownership: `src/pty_terminal.hpp`, `src/agentic_observability.cpp`.
- Status: L0.
- Missing: command execution + streaming output.
- Required changes: pipe command stdout/stderr to terminal pane.
- Acceptance: run `dir` → listing appears in terminal.
- Positive test: `dir` → file list shown.
- Negative test: failing command → exit code shown, no crash.
- Evidence: command output log.
- Blockers: none.
- Certification: L0.

**FG093 — Debugger attach and launch**
- Capability: launch executable under debugger; break on entry.
- Source/ownership: `src/debug_logger.cpp`, `src/win32_kernel_bridge_nomasm.cpp`.
- Status: L0; `debug_logger.cpp` exists but no debugger integration.
- Missing: DbgEng / DebugActiveProcess integration.
- Required changes: attach debugger; set entry breakpoint.
- Acceptance: debug `test_foo.exe` → breaks at entry; registers visible.
- Positive test: launch debug → stopped at entry.
- Negative test: none required.
- Evidence: debug session log; register dump.
- Blockers: Windows debugger API; **UNVERIFIED**.
- Certification: L0.

**FG094 — Breakpoints set/hit**
- Capability: set breakpoint; execution stops at line.
- Source/ownership: same as FG093.
- Status: L0.
- Missing: breakpoint management + hit detection.
- Required changes: BP list; stop on hit.
- Acceptance: BP at line 42 → hit → line 42 shown.
- Positive test: BP hit → correct line.
- Negative test: BP never hit → runs to completion.
- Evidence: BP hit log.
- Blockers: Windows debugger; **UNVERIFIED**.
- Certification: L0.

**FG095 — Registers and memory inspection**
- Capability: view registers; read memory at address.
- Source/ownership: same as FG093.
- Status: L0.
- Missing: register/memory read commands.
- Required changes: `read_memory(addr, size)`; `get_registers()`.
- Acceptance: read memory → bytes returned; registers populated.
- Positive test: read known address → expected bytes.
- Negative test: invalid address → error, no crash.
- Evidence: memory/register dump.
- Blockers: Windows debugger; **UNVERIFIED**.
- Certification: L0.

**FG096 — Step over / into / out of**
- Capability: single-step execution control.
- Source/ownership: same as FG093.
- Status: L0.
- Missing: step operations.
- Required changes: StepOver/StepInto/StepOut.
- Acceptance: step over line → advances one source line.
- Positive test: step → PC advances.
- Negative test: none required.
- Evidence: step log (PC values).
- Blockers: Windows debugger; **UNVERIFIED**.
- Certification: L0.

**FG097 — Call stack view**
- Capability: display call stack with frames.
- Source/ownership: same as FG093.
- Status: L0.
- Missing: stack walk (`StackWalk64`).
- Required changes: capture stack on stop.
- Acceptance: stopped → call stack shows ≥1 frame with function names.
- Positive test: stop in function → stack shows it.
- Negative test: none required.
- Evidence: stack-trace log.
- Blockers: Windows debugger; **UNVERIFIED**.
- Certification: L0.

**FG098 — Watch / variable inspection**
- Capability: inspect variable value by name.
- Source/ownership: same as FG093 + symbol table.
- Status: L0.
- Missing: symbol → address → value resolution.
- Required changes: `EvaluateVariable(name)`.
- Acceptance: watch `x` → current value shown.
- Positive test: known variable → correct value.
- Negative test: unknown variable → "not found".
- Evidence: variable-inspection log.
- Blockers: Windows debugger; **UNVERIFIED**.
- Certification: L0.

**FG099 — Exception notification**
- Capability: debuggee exception → debugger notified; shows exception record.
- Source/ownership: same as FG093 + `watchdog_service.cpp`.
- Status: L0.
- Missing: exception event handling.
- Required changes: handle `EXCEPTION_DEBUG_EVENT`.
- Acceptance: debuggee AV → debugger breaks; exception code shown.
- Positive test: trigger AV → debugger breaks with `0xC0000005`.
- Negative test: none required.
- Evidence: exception log.
- Blockers: Windows debugger; **UNVERIFIED**.
- Certification: L0.

**FG100 — Terminate debug session cleanly**
- Capability: stop debugging; debuggee terminated; resources freed.
- Source/ownership: same as FG093.
- Status: L0.
- Missing: clean detach/terminate.
- Required changes: `TerminateDebugProcess()`; handle cleanup.
- Acceptance: stop debug → debuggee gone; no leaked handles.
- Positive test: stop → process exited, handles freed.
- Negative test: none required.
- Evidence: process/handle log.
- Blockers: Windows debugger; **UNVERIFIED**.
- Certification: L0.

### Domain 08 — Git and collaboration (FG101–FG110)

**FG101 — Git status / diff in IDE**
- Capability: show working-tree status; diff of changed files.
- Source/ownership: `__git_status.txt`, `__git_diff.txt` scripts; no IDE-integrated git found.
- Status: L0; git data present only as scripts/logs, not IDE feature.
- Missing: libgit2 or `git` subprocess integration; status/diff UI.
- Required changes: invoke `git status --porcelain`; render changed files.
- Acceptance: modify file → IDE shows it as modified; diff viewable.
- Positive test: edit file → status shows modified.
- Negative test: none required.
- Evidence: status output; diff view.
- Blockers: none.
- Certification: L0.

**FG102 — Git commit from IDE**
- Capability: stage files; commit with message.
- Source/ownership: `__git_commit.txt`, `__git_add.txt` scripts.
- Status: L0; commit only via scripts.
- Missing: commit dialog + `git commit` invocation.
- Required changes: commit UI; run `git commit -m`.
- Acceptance: stage + commit → `git log` shows new commit.
- Positive test: commit → log updated.
- Negative test: empty message → rejected.
- Evidence: `git log` output.
- Blockers: none.
- Certification: L0.

**FG103 — Git push/pull**
- Capability: push to remote; pull changes.
- Source/ownership: `__git_add.txt`, `__git_commit.txt` scripts; `push_attempt.txt`.
- Status: L0.
- Missing: remote sync UI; credential handling.
- Required changes: push/pull dialog; `git push`/`git pull`.
- Acceptance: push → remote accepts; pull → local updated.
- Positive test: push → success.
- Negative test: no remote → error, no crash.
- Evidence: push/pull output.
- Blockers: none.
- Certification: L0.

**FG104 — Branch create/switch**
- Capability: create and switch branches.
- Source/ownership: `git branch` scripts.
- Status: L0.
- Missing: branch UI.
- Required changes: `git branch`/`git checkout` via subprocess.
- Acceptance: create `feature/x` → switch works; `git branch` shows it.
- Positive test: create+switch → current branch is `feature/x`.
- Negative test: existing branch → error, no crash.
- Evidence: `git branch` output.
- Blockers: none.
- Certification: L0.

**FG105 — Merge / conflict detection**
- Capability: detect merge conflicts; show conflict markers.
- Source/ownership: none found.
- Status: L0.
- Missing: merge integration.
- Required changes: `git merge`; parse conflicts; highlight in editor.
- Acceptance: conflicting merge → files marked conflicted.
- Positive test: conflict → conflict UI shown.
- Negative test: clean merge → completed, no UI.
- Evidence: merge result log.
- Blockers: none.
- Certification: L0.

**FG106 — Stash**
- Capability: stash/unstash changes.
- Source/ownership: none found.
- Status: L0.
- Missing: stash commands.
- Required changes: `git stash`/`git stash pop`.
- Acceptance: stash → working tree clean; pop → changes restored.
- Positive test: stash+pop → changes back.
- Negative test: nothing to stash → "no changes", no crash.
- Evidence: stash log.
- Blockers: none.
- Certification: L0.

**FG107 — Gitignore honored**
- Capability: ignored files not shown as changes.
- Source/ownership: `.gitignore` present.
- Status: L1 implemented (`.gitignore` exists).
- Missing: UI respects `.gitignore`.
- Required changes: filter status by `.gitignore`.
- Acceptance: `build/` file added → not in status list.
- Positive test: ignored file → absent from status.
- Negative test: non-ignored file → present.
- Evidence: status list; `.gitignore`.
- Blockers: none.
- Certification: L2.

**FG108 — Remote repository browse**
- Capability: view remotes; fetch remote branches.
- Source/ownership: none found.
- Status: L0.
- Missing: remote UI.
- Required changes: `git remote -v`; `git ls-remote`.
- Acceptance: remotes listed; branches fetchable.
- Positive test: `git remote -v` → origin shown.
- Negative test: no remotes → empty list.
- Evidence: remote log.
- Blockers: none.
- Certification: L0.

**FG109 — Commit history view**
- Capability: view `git log` graph in IDE.
- Source/ownership: `__git_log.txt` script.
- Status: L0.
- Missing: log UI.
- Required changes: `git log --graph --oneline`; render list.
- Acceptance: history panel shows commits with messages.
- Positive test: log → commits listed.
- Negative test: empty repo → "no commits".
- Evidence: log output.
- Blockers: none.
- Certification: L0.

**FG110 — Collaborative session (live share)**
- Capability: share workspace/edits with peer (future).
- Source/ownership: `src/webrtc_signaling.cpp`, `src/remote_cluster/`.
- Status: L0; `webrtc_signaling.cpp` exists but not integrated.
- Missing: live-share protocol.
- Required changes: WebRTC signaling; sync edits.
- Acceptance: peer joins → sees cursor/edits (future scope).
- Positive test: none (deferred).
- Negative test: none (deferred).
- Evidence: N/A.
- Blockers: future feature; **BLOCKED** (not in scope).
- Certification: L0.

### Domain 13 — Agentic engineering (FG111–FG120)

**FG111 — Agent task planning**
- Capability: given an objective, agent produces a plan with steps.
- Source/ownership: `src/agent/planner.cpp`, `src/agent/meta_planner.cpp`, `src/agentic_engine.cpp`.
- Status: L1 implemented (`planner.cpp`, `meta_planner.cpp`, `agentic_engine.cpp` 55 KB).
- Missing: plan validity test (steps executable, ordered).
- Required changes: `test_agent_planner.cpp`; verify plan steps map to available tools.
- Acceptance: objective "fix bug X" → plan with ≥1 step; each step has tool + args.
- Positive test: known objective → plan generated.
- Negative test: ambiguous objective → plan or clarification request.
- Evidence: plan JSON.
- Blockers: none.
- Certification: L2.

**FG112 — Agent file edit (apply patch)**
- Capability: agent proposes source edit; applied to file.
- Source/ownership: `src/agent/agent_hot_patcher.cpp`, `src/agent/self_patch.cpp`, `src/agentic_text_edit.cpp`.
- Status: L1 implemented (`agent_hot_patcher.cpp`, `self_patch.cpp`).
- Missing: edit correctness + rollback on failure.
- Required changes: `test_agent_edit.cpp`; apply patch → compile → rollback if broken.
- Acceptance: agent edit applied → file parses; if build breaks, auto-rollback.
- Positive test: edit applied → builds.
- Negative test: breaking edit → rolled back.
- Evidence: before/after file hash; rollback log.
- Blockers: none.
- Certification: L2.

**FG113 — Agent build/test invocation**
- Capability: agent triggers build and tests; reads results.
- Source/ownership: `src/agent/action_executor.cpp`, `src/agent/delegated_agents.cpp`.
- Status: L1 implemented (`action_executor.cpp`, `delegated_agents.cpp`).
- Missing: parse build/test output; map errors to source locations.
- Required changes: parse compiler diagnostics; link to file:line.
- Acceptance: agent runs build → failure list with file:line:message.
- Positive test: broken source → build error reported with location.
- Negative test: clean source → build pass.
- Evidence: build-parse log.
- Blockers: Windows build; **UNVERIFIED**.
- Certification: L1.

**FG114 — Agent self-test gate**
- Capability: agent runs its own test gate before reporting done.
- Source/ownership: `src/agent/self_test_gate.cpp`, `src/agent/self_test.hpp`.
- Status: L1 implemented (`self_test_gate.cpp`).
- Missing: gate enforces pass threshold; failure blocks completion.
- Required changes: `self_test_gate` returns pass/fail; agent respects it.
- Acceptance: gate fails → agent reports incomplete, not done.
- Positive test: failing gate → agent stops.
- Negative test: passing gate → agent proceeds.
- Evidence: gate result log.
- Blockers: none.
- Certification: L2.

**FG115 — Agent rollback on failure**
- Capability: agent change that breaks tests is reverted automatically.
- Source/ownership: `src/agent/rollback.cpp`, `src/agent/agent_hot_patcher.cpp`.
- Status: L1 implemented (`rollback.cpp`).
- Missing: automatic trigger on test failure.
- Required changes: wire test failure → rollback last agent change.
- Acceptance: breaking edit → tests fail → rollback → tests pass again.
- Positive test: break → rollback → green.
- Negative test: none required.
- Evidence: rollback log; test results before/after.
- Blockers: none.
- Certification: L2.

**FG116 — Agent bounded repair loop**
- Capability: agent retries fix up to N times; stops if unresolved.
- Source/ownership: `src/agent/adaptive_retry.cpp`, `src/agent/agentic_failure_detector.cpp`.
- Status: L1 implemented (`adaptive_retry.cpp`, `agentic_failure_detector.cpp`).
- Missing: max-attempt limit; escalation on exhaustion.
- Required changes: `max_attempts` cap; on exhaustion, hand off to human.
- Acceptance: failing fix attempted 3× → agent stops, reports blocker.
- Positive test: unfixable → 3 attempts → stop.
- Negative test: fixable → resolves within limit.
- Evidence: attempt log.
- Blockers: none.
- Certification: L2.

**FG117 — Agent tool authority (sandbox)**
- Capability: agent can only use authorized tools (file, build, test, git).
- Source/ownership: `src/deep2/AgentToolAuthority.cpp`, `src/deep2/AgentToolRegistry.hpp`.
- Status: L1 implemented (`AgentToolAuthority.cpp`, `AgentToolRegistry.hpp`).
- Missing: authority check enforced per call; deny list.
- Required changes: `Authorize(tool, args)` before every agent action; log denials.
- Acceptance: unauthorized tool → denied, logged, no action.
- Positive test: `delete_system32` → denied.
- Negative test: `read_file` allowed → proceeds.
- Evidence: authorization log (allow/deny).
- Blockers: none.
- Certification: L2.

**FG118 — Agent output reviewable**
- Capability: all agent changes shown as diff before user applies.
- Source/ownership: `src/agentic_text_edit.cpp`, `src/refactor_preview.cpp`.
- Status: L1 implemented (`refactor_preview.cpp`).
- Missing: preview UI for agent edits.
- Required changes: render diff; user approve/reject.
- Acceptance: agent proposes edit → diff shown; user applies or rejects.
- Positive test: user rejects → file unchanged.
- Negative test: none required.
- Evidence: diff preview; apply/reject log.
- Blockers: none.
- Certification: L1.

**FG119 — Agent session persistence**
- Capability: agent state survives restart; resumes task.
- Source/ownership: `src/agent/agentic_loop_state.cpp`, RAMF.
- Status: L1 implemented (`agentic_loop_state.cpp`).
- Missing: persist loop state to RAMF; resume on restart.
- Required changes: save state to RAMF; `test_agent_resume.cpp`.
- Acceptance: kill agent mid-task → restart → resumes same task.
- Positive test: kill+restart → task continues.
- Negative test: corrupt state → fresh start, no crash.
- Evidence: resume log.
- Blockers: RAMF persistence not certified (FG151).
- Certification: L1.

**FG120 — Agent ↔ IDE integration (commands executed in IDE)**
- Capability: agent commands (open file, build, test) executed in the actual IDE.
- Source/ownership: `src/agentic_ide.cpp`, `src/agent/ide_agent_bridge.cpp`.
- Status: L1 implemented (`ide_agent_bridge.cpp` exists).
- Missing: end-to-end: agent command → IDE action → result reported.
- Required changes: `test_agent_ide_bridge.cpp`; full loop.
- Acceptance: agent says "open foo.cpp" → IDE opens it → agent notified.
- Positive test: open command → file opened in IDE.
- Negative test: nonexistent file → error reported to agent.
- Evidence: bridge command/result log.
- Blockers: Windows IDE; **UNVERIFIED**.
- Certification: L1.

---

## Batch 5 — Intelligence closure (FG121–FG150)

### Domain 12 — AI assistant and Copilot (FG121–FG130)

**FG121 — Copilot chat panel**
- Capability: user sends natural-language request; model responds in chat.
- Source/ownership: `src/ai_model_caller.cpp`, `src/cloud_api_client.cpp`, `src/chat_interface.cpp`.
- Status: L1 implemented (`ai_model_caller.cpp`, `chat_interface.cpp`).
- Missing: local-model fallback; chat history persistence.
- Required changes: local GGUF fallback via Deep2; save chat to RAMF.
- Acceptance: user message → assistant response displayed.
- Positive test: send "hello" → response non-empty.
- Negative test: empty message → no response or placeholder.
- Evidence: chat transcript log.
- Blockers: none.
- Certification: L1.

**FG122 — Copilot context awareness (open file as context)**
- Capability: assistant sees current open file content.
- Source/ownership: `src/ai_integration_hub.cpp`, `src/CodebaseContextAnalyzer.h`.
- Status: L1 implemented (`ai_integration_hub.cpp`, `CodebaseContextAnalyzer.h`).
- Missing: context window size limit; context freshness on edit.
- Required changes: inject open-file text into prompt; truncate to context limit.
- Acceptance: ask "what does this function do?" → answer references open file.
- Positive test: context-aware answer correct.
- Negative test: no file open → assistant says no context.
- Evidence: prompt-with-context log.
- Blockers: none.
- Certification: L1.

**FG123 — Copilot code suggestion (apply to editor)**
- Capability: assistant suggests code; user applies to active editor.
- Source/ownership: `src/ai_model_caller.cpp`, `src/agentic_text_edit.cpp`.
- Status: L1 implemented.
- Missing: suggestion diff preview; apply-to-cursor.
- Required changes: render suggestion as diff; insert at caret.
- Acceptance: suggest function → diff shown; apply → text inserted at caret.
- Positive test: apply suggestion → buffer updated.
- Negative test: reject → buffer unchanged.
- Evidence: suggestion diff log.
- Blockers: none.
- Certification: L1.

**FG124 — Model selection (switch models without restart)**
- Capability: change active model at runtime; IDE continues.
- Source/ownership: `src/deep2/ModelRegistry/`, `src/ai_model_caller.cpp`.
- Status: L1 implemented (model registry exists).
- Missing: model-switch UI + active-model swap.
- Required changes: model dropdown; swap Deep2 active model handle.
- Acceptance: switch model A→B → next generation uses B.
- Positive test: switch → model name in status bar changes.
- Negative test: invalid model → keep current, error logged.
- Evidence: active-model log.
- Blockers: none.
- Certification: L1.

**FG125 — Copilot history / conversation restore**
- Capability: reopen previous chat; messages restored.
- Source/ownership: `src/settings_persistence.cpp`, RAMF.
- Status: L1 implemented (settings persistence exists).
- Missing: chat log persisted; restore on startup.
- Required changes: write chat to `.rawrxd/chat/...json`; reload.
- Acceptance: close IDE with chat → reopen → same messages.
- Positive test: close+reopen → transcript matches.
- Negative test: corrupt chat file → empty chat, no crash.
- Evidence: chat file; restored transcript hash.
- Blockers: none.
- Certification: L1.

**FG126 — Copilot rate-limit / quota handling**
- Capability: on cloud API 429/quota, backoff and inform user.
- Source/ownership: `src/cloud_api_client.cpp`, `src/rate_limiting_engine.cpp`.
- Status: L1 implemented (`rate_limiting_engine.cpp`).
- Missing: backoff strategy tested.
- Required changes: exponential backoff; `test_rate_limit.cpp`.
- Acceptance: 429 response → wait, retry, success or user-visible message.
- Positive test: simulate 429 → retry after backoff.
- Negative test: none required.
- Evidence: rate-limit log.
- Blockers: none.
- Certification: L2.

**FG127 — Copilot streaming response**
- Capability: tokens stream into chat as generated.
- Source/ownership: `src/ai_model_caller.cpp`, `src/deep2/streamer/`.
- Status: L0; audit lists token delivery pending.
- Missing: streaming callback to chat UI.
- Required changes: token callback; append to chat bubble incrementally.
- Acceptance: generation → text appears token-by-token, not all at once.
- Positive test: stream → incremental text appearance.
- Negative test: cancel → stream stops.
- Evidence: streaming token log.
- Blockers: token delivery not implemented (FG075).
- Certification: L0.

**FG128 — Copilot safety filter**
- Capability: blocked/refused content not rendered.
- Source/ownership: `src/ai_model_caller.cpp` (not found as safety).
- Status: L0.
- Missing: safety classifier / refusal handling.
- Required changes: refuse or sanitize disallowed requests.
- Acceptance: disallowed request → refusal message, no harmful content.
- Positive test: blocked topic → refusal.
- Negative test: normal topic → answered.
- Evidence: safety log.
- Blockers: none.
- Certification: L0.

**FG129 — Copilot usage telemetry**
- Capability: record requests, tokens, latency (opt-in).
- Source/ownership: `src/telemetry_collector.cpp`, `src/agent/telemetry_collector.cpp`.
- Status: L1 implemented (`telemetry_collector.cpp`).
- Missing: opt-in consent; telemetry export.
- Required changes: consent dialog; `telemetry.log` append.
- Acceptance: enabled → request logged; disabled → nothing logged.
- Positive test: enable + request → telemetry entry present.
- Negative test: disable + request → no entry.
- Evidence: telemetry log.
- Blockers: none.
- Certification: L1.

**FG130 — Copilot offline mode (local model only)**
- Capability: no cloud calls; uses local GGUF via Deep2.
- Source/ownership: `src/ai_model_caller.cpp`, Deep2 local path.
- Status: L0.
- Missing: force-local flag; cloud shortcuts disabled.
- Required changes: `OfflineMode` gate; local model required.
- Acceptance: offline + local model → chat works; cloud UI disabled.
- Positive test: offline → local model answers.
- Negative test: offline + no model → error, no cloud fallback.
- Evidence: network-capture showing zero outbound.
- Blockers: none.
- Certification: L0.

### Domain 14 — REAP and failure handling (FG131–FG140)

**FG131 — Failure detection (crash / exception / hang)**
- Capability: detect process crash, unhandled exception, UI hang.
- Source/ownership: `src/agent/agentic_failure_detector.cpp`, `src/sentinel_watchdog.cpp`, `src/watchdog_service.cpp`.
- Status: L1 implemented (`agentic_failure_detector.cpp`, watchdogs).
- Missing: hang detection (no heartbeat) tested.
- Required changes: heartbeat watchdog; `test_failure_detection.cpp`.
- Acceptance: freeze UI → detector flags hang within threshold.
- Positive test: hang → failure event raised.
- Negative test: healthy → no false positive.
- Evidence: failure event log.
- Blockers: Windows watchdog; **UNVERIFIED**.
- Certification: L1.

**FG132 — Failure classification**
- Capability: classify failure (crash, OOM, GPU-lost, build-fail, test-fail).
- Source/ownership: `src/agent/agentic_failure_detector.cpp`.
- Status: L1 implemented.
- Missing: classification taxonomy; test each class.
- Required changes: enum `FailureKind`; classify each detected event.
- Acceptance: GPU-lost → classified `GPU_LOST`; AV → `CRASH`.
- Positive test: injected failure → correct class.
- Negative test: none required.
- Evidence: classification log.
- Blockers: none.
- Certification: L2.

**FG133 — Bounded repair (REAP loop)**
- Capability: on failure, agent attempts fix up to N times; then escalates.
- Source/ownership: `src/agent/adaptive_retry.cpp`, `src/agentic_engine.cpp`.
- Status: L1 implemented (`adaptive_retry.cpp`).
- Missing: max-attempt cap + escalation.
- Required changes: `REAP_MAX_ATTEMPTS`; on exhaustion, create issue/ticket.
- Acceptance: unfixable failure → N attempts → escalate, stop.
- Positive test: unfixable → N attempts → escalation ticket.
- Negative test: fixable → resolves within N.
- Evidence: attempt log; ticket created.
- Blockers: none.
- Certification: L2.

**FG134 — Rollback on failed repair**
- Capability: repair change that worsens state is reverted.
- Source/ownership: `src/agent/rollback.cpp`.
- Status: L1 implemented (`rollback.cpp`).
- Missing: automatic rollback when post-repair tests fail.
- Required changes: run tests after repair; rollback if fail.
- Acceptance: repair breaks tests → rollback → pre-repair state restored.
- Positive test: break → rollback → green.
- Negative test: none required.
- Evidence: rollback log; test results.
- Blockers: none.
- Certification: L2.

**FG135 — Transactional recovery**
- Capability: multi-step change committed atomically; partial change rolled back.
- Source/ownership: `src/transaction_journal.cpp`, `src/agent/rollback.cpp`.
- Status: L1 implemented (`transaction_journal.cpp`).
- Missing: journal commit/abort tested.
- Required changes: `test_transaction_journal.cpp`; commit vs abort.
- Acceptance: commit → changes durable; abort → none applied.
- Positive test: commit → state changed.
- Negative test: abort → state unchanged.
- Evidence: journal state log.
- Blockers: none.
- Certification: L2.

**FG136 — Failure evidence capture**
- Capability: each failure records minidump, logs, state snapshot.
- Source/ownership: `src/watchdog_service.cpp`, `src/system_integrity_audit_trail.cpp`.
- Status: L1 implemented (audit trail, watchdog).
- Missing: evidence bundle archived per failure.
- Required changes: `FailureEvidenceBundle` (minidump + logs + state).
- Acceptance: crash → bundle dir created with dump + logs.
- Positive test: crash → bundle present and readable.
- Negative test: none required.
- Evidence: bundle directory listing.
- Blockers: Windows minidump; **UNVERIFIED**.
- Certification: L1.

**FG137 — Recovery to last known good**
- Capability: restore to last verified-good state after repeated failures.
- Source/ownership: `src/agent/rollback.cpp`, RAMF checkpoints.
- Status: L1 implemented (rollback + RAMF).
- Missing: checkpoint creation on verified-good; restore path.
- Required changes: checkpoint on green build; restore on repeated failure.
- Acceptance: 3 consecutive failures → restore to last checkpoint → green.
- Positive test: fail loop → restore → green.
- Negative test: no checkpoint → report no-recovery.
- Evidence: checkpoint log; restore result.
- Blockers: RAMF not certified (FG151).
- Certification: L1.

**FG138 — Failure suppression of noise**
- Capability: transient/duplicate failures not re-reported endlessly.
- Source/ownership: `src/agentic_observability.cpp`.
- Status: L0.
- Missing: deduplication + suppression window.
- Required changes: dedupe by failure signature; suppress repeats for N minutes.
- Acceptance: same crash 5× in 1 min → reported once.
- Positive test: repeated crash → single report.
- Negative test: different crash → reported separately.
- Evidence: suppression log.
- Blockers: none.
- Certification: L1.

**FG139 — Genesis expression dispatch crash (blocker)**
- Capability: Genesis expression dispatch must not access-violate.
- Source/ownership: `src/asm/genesis/genesis_expression.asm`, `src/genesis_native_runner.cpp`.
- Status: L0; audit lists "Genesis expression dispatch: Access violation — Critical".
- Missing: fix the AV; add null/bounds checks.
- Required changes: audit `genesis_expression.asm` pointer arithmetic; add guards.
- Acceptance: dispatch expression → no AV; result or error returned.
- Positive test: valid expression → result.
- Negative test: malformed expression → error, no crash.
- Evidence: dispatch log; crash absent.
- Blockers: asm requires ml64; **BLOCKED** (critical crash).
- Certification: L0; **BLOCKED**.

**FG140 — Repository-scale ingestion (blocker)**
- Capability: ingest full repository without crash.
- Source/ownership: `src/semantic_search_impl.cpp`, `src/vector_index.cpp`, Genesis ingestion.
- Status: L0; audit lists "Repository-scale ingestion: Large-workspace crash — Critical".
- Missing: chunked/streaming ingestion with memory bound.
- Required changes: chunk files; bound RAM; `test_repo_ingest.cpp` on `F:\rawrxd`.
- Acceptance: ingest repo → completes, no crash, memory bounded.
- Positive test: ingest rawrxd → complete.
- Negative test: none required.
- Evidence: ingestion log; peak RSS.
- Blockers: crash unfixxed; **BLOCKED** (critical crash).
- Certification: L0; **BLOCKED**.

### Domain 15 — Genesis intelligence (FG141–FG150)

**FG141 — Genesis cold start / restoration**
- Capability: after process exit, Genesis restores learned knowledge.
- Source/ownership: `src/asm/genesis/genesis_persist.asm`, `src/genesis_native_runner.cpp`, RAMF.
- Status: L1 implemented (`genesis_persist.asm`, `genesis_native_runner.cpp`).
- Missing: cold-restoration test; knowledge retained across restart.
- Required changes: `test_genesis_cold_start.cpp`; learn → exit → restart → recall.
- Acceptance: teach fact; restart; query → fact recalled.
- Positive test: learn "x=1" → restart → query "x" → "1".
- Negative test: none required.
- Evidence: pre/post-restart query log.
- Blockers: asm + RAMF not certified here.
- Certification: L1 implemented; **UNVERIFIED** runtime.

**FG142 — Genesis knowledge acquisition (new subject)**
- Capability: learn unfamiliar subject; answer questions about it.
- Source/ownership: `src/asm/genesis/genesis_learn.asm`, `src/genesis_native_runner.cpp`.
- Status: L1 implemented (audit: "Native knowledge acquisition: Demonstrated").
- Missing: independent verification on novel subject.
- Required changes: `test_genesis_acquire.cpp`; teach unseen topic; quiz.
- Acceptance: teach unseen topic → correct answers; unknown → abstain.
- Positive test: new topic → correct Q&A.
- Negative test: unknown subject → abstention (no hallucination).
- Evidence: Q&A log.
- Blockers: asm unverified here.
- Certification: L1 (historical claim); **UNVERIFIED**.

**FG143 — Genesis unknown-subject abstention**
- Capability: says "I don't know" instead of hallucinating.
- Source/ownership: same as FG142; audit: "Unknown-subject abstention: Demonstrated".
- Status: L1 implemented (historical claim).
- Missing: abstention rate measured.
- Required changes: `test_genesis_abstain.cpp`; 100 unknown queries → count abstentions.
- Acceptance: ≥90% of unknown queries abstain.
- Positive test: unknown → "I don't know".
- Negative test: known → answered.
- Evidence: abstention log.
- Blockers: asm unverified here.
- Certification: L1 (historical); **UNVERIFIED**.

**FG144 — Genesis bounded compositional reasoning**
- Capability: compose 2–3 known facts to answer novel question.
- Source/ownership: `src/asm/genesis/genesis_exec_graph.asm`, audit: "Bounded compositional reasoning: Demonstrated".
- Status: L1 implemented (historical claim).
- Missing: composition test suite.
- Required changes: `test_genesis_compose.cpp`; A→B, B→C facts; ask A→C.
- Acceptance: composed answer correct.
- Positive test: A=B, B=C → A=C answered.
- Negative test: none required.
- Evidence: reasoning log.
- Blockers: asm unverified here.
- Certification: L1 (historical); **UNVERIFIED**.

**FG145 — Genesis native code synthesis**
- Capability: generate native (asm/C) implementation; compiles and runs.
- Source/ownership: `src/asm/genesis/genesis_generation.asm`, audit: "Bounded native code synthesis: Demonstrated".
- Status: L1 implemented (historical claim).
- Missing: compile + run generated code.
- Required changes: `test_genesis_synthesize.cpp`; generate `add.asm`; ml64 assemble; run.
- Acceptance: synthesized code compiles and produces correct output.
- Positive test: synthesize `mul3` → result correct.
- Negative test: none required.
- Evidence: generated source; compile log; run output.
- Blockers: ml64 unavailable; **UNVERIFIED**.
- Certification: L1 (historical); **UNVERIFIED**.

**FG146 — Genesis generated-code correctness**
- Capability: 10,064 checks reported passing (audit) — independently re-verified.
- Source/ownership: audit reports 10,064 passing checks.
- Status: L0; historical claim only, not re-verified here.
- Missing: independent re-run of correctness checks.
- Required changes: re-run the 10,064 checks; reconcile count.
- Acceptance: re-run → 10,064 passing (or corrected count with evidence).
- Positive test: checks pass.
- Negative test: mismatch → investigate.
- Evidence: re-run log; count.
- Blockers: asm unverified here; historical count not re-verified.
- Certification: L0; **UNVERIFIED** (historical claim).

**FG147 — Genesis general expression execution (blocker)**
- Capability: arbitrary expression evaluation works.
- Source/ownership: `src/asm/genesis/genesis_expression.asm`; audit: "General expression execution: Blocked".
- Status: L0; blocked per audit.
- Missing: fix expression evaluator; see FG139 (AV root cause).
- Required changes: resolve FG139; complete expression ops.
- Acceptance: `2+3*4` → `14`; no AV.
- Positive test: expression → correct result.
- Negative test: divide-by-zero → error, no crash.
- Evidence: expression result log.
- Blockers: FG139 AV; **BLOCKED**.
- Certification: L0; **BLOCKED**.

**FG148 — Genesis repository-scale ingestion (blocker)**
- Capability: Genesis ingests repo for knowledge (see FG140).
- Source/ownership: same as FG140; audit: "Repository-scale ingestion: Blocked".
- Status: L0; blocked per audit.
- Missing: fix FG140 crash first.
- Required changes: resolve FG140; then ingest.
- Acceptance: repo ingested → queryable knowledge.
- Positive test: ingest → query works.
- Negative test: none required.
- Evidence: ingest log.
- Blockers: FG140; **BLOCKED**.
- Certification: L0; **BLOCKED**.

**FG149 — Genesis synthesis snapshot export (blocker)**
- Capability: export synthesized knowledge to file.
- Source/ownership: audit: "Snapshot export: No output file produced — Critical".
- Status: L0; blocked per audit.
- Missing: export writer.
- Required changes: `test_snapshot_export.cpp`; produce file.
- Acceptance: export → file exists and is valid.
- Positive test: export → file non-empty, parseable.
- Negative test: none required.
- Evidence: export file.
- Blockers: genesis core blocked; **BLOCKED**.
- Certification: L0; **BLOCKED**.

**FG150 — Genesis synthesis snapshot replay (blocker)**
- Capability: replay exported snapshot; same behavior.
- Source/ownership: audit: "Snapshot replay: Not executed — Critical".
- Status: L0; blocked per audit.
- Missing: replay harness; depends on FG149.
- Required changes: `test_snapshot_replay.cpp`; load file; verify behavior.
- Acceptance: replay → identical results to original.
- Positive test: replay → matches original.
- Negative test: none required.
- Evidence: replay log.
- Blockers: FG149; **BLOCKED**.
- Certification: L0; **BLOCKED**.

---

## Batch 6 — Production convergence (FG151–FG180)

### Domain 16 — RAMF and persistent state (FG151–FG160)

**FG151 — RAMF transactional write**
- Capability: write to RAMF is atomic (commit/abort); no partial state visible.
- Source/ownership: `src/asm/genesis/genesis_csr_ramf.asm`, `src/rawrxd_state_mmf.cpp`, `src/shared_memory_manager.cpp` (not found).
- Status: L0; `genesis_csr_ramf.asm` exists; no transactional mmf manager in product src.
- Missing: transaction begin/commit/abort; write-ahead log.
- Required changes: `RAMF_Transaction` API; `test_ramf_transaction.cpp`.
- Acceptance: commit → durable; abort → previous state intact.
- Positive test: commit → state changed; abort → unchanged.
- Negative test: power-loss mid-commit → recover to last good.
- Evidence: transaction log; before/after hash.
- Blockers: asm + mmf unverified here; **UNVERIFIED**.
- Certification: L0.

**FG152 — RAMF read consistency**
- Capability: concurrent readers see consistent snapshot; no torn reads.
- Source/ownership: `src/rawrxd_state_mmf.cpp`, `src/genesis_csr_ramf.asm`.
- Status: L0.
- Missing: versioned snapshot + reader/writer lock.
- Required changes: sequence-lock or copy-on-write; `test_ramf_concurrent_read.cpp`.
- Acceptance: writer commits while readers active → readers see old or new, never torn.
- Positive test: concurrent read → consistent.
- Negative test: none required.
- Evidence: read consistency log.
- Blockers: unverified here.
- Certification: L0.

**FG153 — RAMF persistence across restart**
- Capability: data written to RAMF survives process exit and reboot.
- Source/ownership: `src/asm/genesis/genesis_persist.asm`, `src/rawrxd_state_mmf.cpp`.
- Status: L1 implemented (`genesis_persist.asm`, `rawrxd_state_mmf.cpp`).
- Missing: restart test; data integrity after reboot simulation.
- Required changes: `test_ramf_restart.cpp`; write → kill → restart → read.
- Acceptance: restart → data intact.
- Positive test: write value → restart → value matches.
- Negative test: corrupt mmf → recovery or error, no crash.
- Evidence: pre/post-restart value log.
- Blockers: Windows mmf; **UNVERIFIED**.
- Certification: L1 implemented; **UNVERIFIED**.

**FG154 — RAMF expert registry (for HexMag/Genesis)**
- Capability: register experts (neural/cognitive/constructive) with metadata; discover by capability.
- Source/ownership: HexMag `hx_expert_abi.h` (`HX_EXPERT`, `CapabilityMask`); Genesis `genesis_csr_ramf.asm`.
- Status: L1 implemented (ABI defined; `HX_EXPERT` struct).
- Missing: registry insert/lookup/remove in RAMF.
- Required changes: `RAMF_ExpertRegister/Lookup`; `test_ramf_expert_registry.cpp`.
- Acceptance: register expert → lookup by capability returns it.
- Positive test: register neural expert → lookup finds it.
- Negative test: unknown capability → empty.
- Evidence: registry lookup log.
- Blockers: none (ABI + design); runtime unverified.
- Certification: L1 (ABI defined).

**FG155 — RAMF skill persistence (Genesis learned skills)**
- Capability: Genesis-learned skill persisted to RAMF; reused after restart.
- Source/ownership: `src/asm/genesis/genesis_learn.asm`, `genesis_persist.asm`.
- Status: L1 implemented (learn + persist asm).
- Missing: skill persistence test across restart.
- Required changes: `test_genesis_skill_persist.cpp`; learn skill → restart → execute skill.
- Acceptance: skill learned → restart → skill executes correctly.
- Positive test: learn+restart+execute → correct.
- Negative test: none required.
- Evidence: skill-execution log.
- Blockers: asm unverified here.
- Certification: L1 implemented; **UNVERIFIED**.

**FG156 — RAMF rollback / versioning**
- Capability: RAMF state versioned; rollback to previous version.
- Source/ownership: `src/transaction_journal.cpp`, `src/rawrxd_state_mmf.cpp`.
- Status: L0.
- Missing: version counter; rollback API.
- Required changes: `RAMF_Rollback(version)`; `test_ramf_rollback.cpp`.
- Acceptance: v2 written → rollback to v1 → v1 data readable.
- Positive test: rollback → v1 data.
- Negative test: none required.
- Evidence: rollback log.
- Blockers: none.
- Certification: L0.

**FG157 — RAMF size bound / eviction**
- Capability: RAMF bounded in size; oldest entries evicted when full.
- Source/ownership: `src/rawrxd_state_mmf.cpp`, `src/genesis_csr_ramf.asm`.
- Status: L0.
- Missing: capacity limit + eviction policy.
- Required changes: `RAMF_MAX_BYTES`; LRU eviction; `test_ramf_eviction.cpp`.
- Acceptance: fill beyond cap → oldest evicted; no OOM.
- Positive test: overfill → eviction occurs, no crash.
- Negative test: none required.
- Evidence: eviction log; size log.
- Blockers: none.
- Certification: L0.

**FG158 — RAMF concurrent access safety**
- Capability: multiple threads/processes access RAMF without corruption.
- Source/ownership: `src/shared_memory_manager.cpp` (not found), `src/thread_pool.cpp`.
- Status: L0; no shared-memory manager in product src.
- Missing: mutex/semaphore for RAMF.
- Required changes: named mutex; `test_ramf_concurrent.cpp`.
- Acceptance: 8 threads write/read → no corruption, no crash.
- Positive test: concurrent access → consistent.
- Negative test: none required.
- Evidence: concurrency log.
- Blockers: none.
- Certification: L0.

**FG159 — RAMF corruption recovery**
- Capability: corrupted RAMF detected; recovered or reinitialized safely.
- Source/ownership: `src/rawrxd_state_mmf.cpp`, `src/system_integrity_audit_trail.cpp`.
- Status: L0.
- Missing: checksum + recovery path.
- Required changes: checksum each page; on corruption, reinit from backup/journal.
- Acceptance: flip mmf byte → detected; recovery succeeds or safe error.
- Positive test: corrupt → detected + recovered.
- Negative test: none required.
- Evidence: corruption log.
- Blockers: none.
- Certification: L0.

**FG160 — RAMF audit trail**
- Capability: every RAMF write logged with what, who, when, provenance.
- Source/ownership: `src/system_integrity_audit_trail.cpp`, `src/transaction_journal.cpp`.
- Status: L1 implemented (`system_integrity_audit_trail.cpp`, `transaction_journal.cpp`).
- Missing: RAMF writes routed to audit trail.
- Required changes: `RAMF_Write` → `AuditLog` entry.
- Acceptance: RAMF write → audit entry with timestamp+provenance.
- Positive test: write → audit entry present.
- Negative test: none required.
- Evidence: audit-trail entries.
- Blockers: none.
- Certification: L2.

### Domain 17 — Multimodal and Sunshine (FG161–FG170)

**FG161 — Image input loading**
- Capability: load PNG/JPG; convert to tensor for vision encoder.
- Source/ownership: `src/vision_encoder.cpp`, `src/vision_token_gate.cpp`.
- Status: L1 implemented (`vision_encoder.cpp`, `vision_token_gate.cpp`).
- Missing: image-decode integration (stb_image or WIC).
- Required changes: `load_image_to_tensor(path)`; `test_image_load.cpp`.
- Acceptance: load PNG → tensor non-null, correct dims.
- Positive test: load sample image → tensor.
- Negative test: corrupt image → error, no crash.
- Evidence: tensor shape log.
- Blockers: image lib dependency; **UNVERIFIED**.
- Certification: L1.

**FG162 — Vision encoder forward**
- Capability: image tensor → vision embedding; output non-NaN.
- Source/ownership: `src/vision_encoder.cpp`, `src/vision_quantized_encoder.cpp`.
- Status: L1 implemented.
- Missing: parity vs reference vision model.
- Required changes: `test_vision_parity.cpp`; compare embedding to reference.
- Acceptance: embedding matches reference within tolerance.
- Positive test: known image → embedding matches.
- Negative test: none required.
- Evidence: parity log.
- Blockers: reference vision model; **UNVERIFIED**.
- Certification: L1.

**FG163 — Image-to-text (caption) generation**
- Capability: image → text caption via multimodal model.
- Source/ownership: `src/vision_encoder.cpp`, `src/deep2/Deep2Engine.cpp` (text decoder).
- Status: L0; vision encoder present, captioning not wired.
- Missing: vision→language bridge + caption decoder.
- Required changes: connect vision embedding to Deep2 text input; `test_caption.cpp`.
- Acceptance: image of cat → caption contains "cat".
- Positive test: cat image → "cat" in caption.
- Negative test: none required.
- Evidence: caption output.
- Blockers: multimodal model weights; **UNVERIFIED**.
- Certification: L0.

**FG164 — Image generation (Sunshine)**
- Capability: text prompt → image (Sunshine world generator).
- Source/ownership: `feature/sunshine-world-generator` branch; not in current src.
- Status: L0; feature branch, not mainline.
- Missing: generator integrated into mainline.
- Required changes: merge sunshine generator; `test_image_gen.cpp`.
- Acceptance: prompt → image file produced.
- Positive test: prompt → PNG exists.
- Negative test: none required.
- Evidence: generated image file.
- Blockers: not on mainline branch; **BLOCKED** (branch scope).
- Certification: L0.

**FG165 — Video generation**
- Capability: prompt → video frames.
- Source/ownership: none found.
- Status: L0; not implemented.
- Missing: video encoder/decoder pipeline.
- Required changes: future feature.
- Acceptance: N/A (deferred).
- Blockers: future feature; **BLOCKED**.
- Certification: L0.

**FG166 — Multimodal input fusion**
- Capability: text + image combined into single model input.
- Source/ownership: `src/vision_token_gate.cpp`, `src/vision_kv_isolation.cpp`.
- Status: L1 implemented (gates exist).
- Missing: fusion correctness test.
- Required changes: `test_multimodal_fusion.cpp`; text+image → embedding.
- Acceptance: text+image → fused embedding non-null.
- Positive test: pair → embedding.
- Negative test: none required.
- Evidence: fusion log.
- Blockers: model weights; **UNVERIFIED**.
- Certification: L1.

**FG167 — Audio input**
- Capability: load WAV; convert to spectrogram tensor.
- Source/ownership: `src/voice_assistant_manager.cpp`, `src/voice_chat.cpp`.
- Status: L1 implemented (`voice_assistant_manager.cpp`).
- Missing: audio decode + spectrogram.
- Required changes: `test_audio_load.cpp`; load WAV → tensor.
- Acceptance: WAV → spectrogram tensor correct shape.
- Positive test: sample WAV → tensor.
- Negative test: corrupt WAV → error.
- Evidence: tensor shape log.
- Blockers: audio lib; **UNVERIFIED**.
- Certification: L1.

**FG168 — Audio output (TTS)**
- Capability: text → spoken audio.
- Source/ownership: `src/voice_assistant_manager.cpp`, `src/voice_chat.cpp`.
- Status: L0; voice input present, TTS not found.
- Missing: TTS engine integration.
- Required changes: `test_tts.cpp`; produce audio.
- Acceptance: text → WAV file produced.
- Positive test: "hello" → WAV exists.
- Negative test: none required.
- Evidence: WAV file.
- Blockers: TTS engine; **UNVERIFIED**.
- Certification: L0.

**FG169 — Cross-modal retrieval (image ↔ text)**
- Capability: search images by text query; search text by image.
- Source/ownership: `src/vector_index.cpp`, `src/semantic_search_impl.cpp`.
- Status: L1 implemented (vector index).
- Missing: multimodal embedding space; retrieval test.
- Required changes: `test_crossmodal_retrieve.cpp`.
- Acceptance: query "dog" → returns dog images ranked.
- Positive test: query → relevant images top-ranked.
- Negative test: none required.
- Evidence: retrieval result log.
- Blockers: multimodal model; **UNVERIFIED**.
- Certification: L1.

**FG170 — Multimodal performance (TPS)**
- Capability: multimodal generation meets throughput threshold.
- Source/ownership: `src/bench/`, Deep2 perf.
- Status: L0.
- Missing: multimodal benchmark.
- Required changes: measure tokens/sec or images/sec.
- Acceptance: ≥ threshold on reference hardware.
- Positive test: benchmark → meets threshold.
- Negative test: none required.
- Evidence: perf log (TPS).
- Blockers: hardware/model; **UNVERIFIED**.
- Certification: L0.

### Domain 18 — Production release (FG171–FG180)

**FG171 — Full CTest campaign: zero unexplained failures**
- Capability: all 127 registered tests pass or are documented skips/failures.
- Source/ownership: audit: 127 tests, 46% pass, 69 failures, 2 skips, exit 8.
- Status: L0; failures unreconciled.
- Missing: classify every failure (missing exe, compile, link, runtime, hardware, obsolete, false-positive).
- Required changes: reconcile audit against raw CTest output; fix or retire each failure.
- Acceptance: 0 unexplained failures; 0 missing mandatory executables.
- Positive test: `ctest` → all pass/skip documented.
- Negative test: none required.
- Evidence: CTest XML log; classification matrix.
- Blockers: Windows build + 69 failures; **BLOCKED**.
- Certification: L0; **BLOCKED**.

**FG172 — Missing test executables resolved**
- Capability: every CTest-registered test has a built executable.
- Source/ownership: `tests/CMakeLists.txt`, `smoke_tests.cmake`.
- Status: L0; majority of 69 failures are missing executables.
- Missing: generate missing targets or de-register tests.
- Required changes: inventory tests vs executables; add missing `add_executable`.
- Acceptance: `ctest -N` count == existing test executables.
- Positive test: each test resolves to `.exe`.
- Negative test: unregistered orphan executables removed.
- Evidence: test-vs-exe diff.
- Blockers: Windows build; **UNVERIFIED**.
- Certification: L1.

**FG173 — All mandatory production executables build**
- Capability: all non-EXCLUDE_FROM_ALL targets build (FG051 scope, release gate).
- Source/ownership: `CMakeLists.txt` root; `~dev/rawrxd/CMakeLists.txt`.
- Status: L1; 332 targets, classification pending.
- Missing: mandatory/optional classification enforced.
- Required changes: mark targets; fail on mandatory build error.
- Acceptance: release build → all mandatory `.exe` present.
- Positive test: build → mandatory set complete.
- Negative test: none required.
- Evidence: `.exe` inventory; build log.
- Blockers: Windows/MSVC; **UNVERIFIED**.
- Certification: L2.

**FG174 — Release artifact package**
- Capability: xcopy package or MSI installs and runs.
- Source/ownership: `Deploy-And-Deploy-Production.ps1`; packaging not in repo.
- Status: L0.
- Missing: packaging project; dependency manifest.
- Required changes: produce package; `verify-64bit-dependencies.ps1`.
- Acceptance: clean Windows machine → install → launch RawrXD.
- Positive test: clean VM → launch succeeds.
- Negative test: none required.
- Evidence: VM install log.
- Blockers: no Windows VM; **UNVERIFIED**.
- Certification: L0.

**FG175 — Daily-use workflows pass**
- Capability: open repo, edit, build, debug, AI change, reject/rollback — all work.
- Source/ownership: all domains above integrated.
- Status: L0; integration not tested.
- Missing: end-to-end daily-use test script.
- Required changes: `test_daily_use.ps1`; scripted workflow.
- Acceptance: complete workflow → no crashes; all steps succeed.
- Positive test: scripted day → pass.
- Negative test: none required.
- Evidence: workflow log.
- Blockers: Windows IDE; **UNVERIFIED**.
- Certification: L0.

**FG176 — Deep2 end-to-end inference (all 24 layers + tokens)**
- Capability: full forward pass + actual token delivery on GPU.
- Source/ownership: `src/deep2/Deep2Engine_GpuForward.cpp`, receipt EP18 layers 0–16.
- Status: L1; layers 0–16 routed; token delivery pending (FG074, FG075, FG084).
- Missing: layers 17–23; token callback.
- Acceptance: generate N tokens → all delivered; 24 layers executed.
- Positive test: prompt → N tokens returned.
- Negative test: none required.
- Evidence: token log; layer-23 receipt.
- Blockers: R9700 unavailable; **BLOCKED** (GPU).
- Certification: L1 (partial); **BLOCKED**.

**FG177 — Multi-GPU execution and teardown**
- Capability: dual-GPU inference; no leaked allocations on exit.
- Source/ownership: `src/deep2/Deep2MultiGpuLayerPlan.hpp`, `Deep2DualGpuBalancer.cpp`.
- Status: L1 implemented; receipt EP18 638-record sequential dual-GPU parity.
- Missing: teardown leak test.
- Required changes: `test_multi_gpu_teardown.cpp`; alloc/free balance.
- Acceptance: exit → GPU allocations = 0.
- Positive test: run+exit → no leaks.
- Negative test: none required.
- Evidence: allocation log.
- Blockers: 2×R9700; **UNVERIFIED**.
- Certification: L1 (receipt); **UNVERIFIED** teardown.

**FG178 — Agentic engineering acceptance (bounded repair)**
- Capability: agent fixes an unfamiliar bug within bounds; rollback on failure.
- Source/ownership: `src/agent/`, `src/agentic_engine.cpp`.
- Status: L1 implemented (planner, patcher, retry, rollback).
- Missing: end-to-end bug-fix scenario measured.
- Required changes: `test_agentic_bugfix.cpp`; inject bug; agent fixes; verify.
- Acceptance: injected bug → agent fixes → tests pass; or rollback within N attempts.
- Positive test: bug → fixed or rolled back.
- Negative test: none required.
- Evidence: agent fix log; test results.
- Blockers: none.
- Certification: L2.

**FG179 — REAP bounded recovery passes**
- Capability: failure → detect → classify → repair → rollback → recover; all bounded.
- Source/ownership: `src/agent/agentic_failure_detector.cpp`, `rollback.cpp`, `adaptive_retry.cpp`.
- Status: L1 implemented; integrated REAP loop not tested.
- Missing: end-to-end failure scenario.
- Required changes: `test_reap_e2e.cpp`; inject crash; verify recovery.
- Acceptance: crash → recovered to last good within time bound.
- Positive test: crash → recovery → green.
- Negative test: none required.
- Evidence: recovery log; time-to-recover.
- Blockers: Windows crash handling; **UNVERIFIED**.
- Certification: L2.

**FG180 — Production release certified**
- Capability: all gates in this document dispositioned; release decision made.
- Source/ownership: this ledger; certification authority R27/R28 held.
- Status: L0; certification held (R27=LIVE_E2E_PASS, R28=APPLY_HELD, PROMOTE=0).
- Missing: all critical-path blockers resolved (FG139, FG140, FG147–FG150, FG171).
- Required changes: resolve blockers; re-audit; certify or hold.
- Acceptance: every gate has status + evidence; release = CERTIFIED or explicitly HELD.
- Positive test: ledger complete → decision recorded.
- Negative test: none required.
- Evidence: this document; disposition summary.
- Blockers: 5 critical blockers open; certification HELD.
- Certification: L0; **HELD**.

---

## HexMag unified expert execution ABI (integration cross-reference)

The HexMag MoE V2 runtime (`src/hexmag/hexmag_moe.asm` + `src/hexmag/hx_expert_abi.h`) is the shared native expert execution fabric referenced by several gates:

- **FG154** — RAMF expert registry uses the `HX_EXPERT` descriptor and `CapabilityMask` routing.
- **FG081–FG090** — Deep2 GPU neural experts register as `HX_EXPERT_KIND_NUMERICAL`.
- **FG141–FG150** — Genesis cognitive experts register as `HX_EXPERT_KIND_COGNITIVE`.
- **FG111–FG120** — compiler/constructive experts register as `HX_EXPERT_KIND_CONSTRUCTIVE`.
- **FG131–FG140** — REAP executes through the HexMag fabric with `ExecutionBudget` and `VerifyProc`.

**Implemented and numerically verified (Linux harness):** `hx_route`, `hx_exp`, `hx_dense`, `hx_mix`, `hx_forward`, `hx_project`, `hx_swiglu` — 24/24 acceptance tests pass (receipt: `acceptance/receipts/HEXMAG_MOE_V2_NUMERICAL_ACCEPTANCE.receipt.txt`). Windows `ml64` assembly and physical-GPU verification remain `PENDING`.

---

## Batch → gate cross-reference

| Batch | Gates | Domains | Theme |
|-------|-------|---------|-------|
| 1 | FG001–FG030 | 01 Application lifecycle, 02 Native editor, 03 Workspace management | Foundation closure |
| 2 | FG031–FG060 | 04 IDE user interface, 05 Language intelligence, 06 Build and compiler | Professional IDE closure |
| 3 | FG061–FG090 | 09 Model infrastructure, 10 Deep2 inference, 11 GPU and multi-GPU | Native inference closure |
| 4 | FG091–FG120 | 07 Terminal and debugger, 08 Git and collaboration, 13 Agentic engineering | Engineering workflow closure |
| 5 | FG121–FG150 | 12 AI assistant and Copilot, 14 REAP and failure handling, 15 Genesis intelligence | Intelligence closure |
| 6 | FG151–FG180 | 16 RAMF and persistent state, 17 Multimodal and Sunshine, 18 Production release | Production convergence |

Note: Domains are regrouped from the original audit (domain 07/08 moved to Batch 4; domain 13 moved to Batch 4) to match the six-batch theme structure. FG identifiers are contiguous and unique.

---

## Identifier validation

- Total gates: **180** (`FG001`–`FG180`), contiguous, unique — validated programmatically; none missing or duplicated.
- Domains: **18**, exactly 10 gates each.
- Batches: **6**, exactly 30 gates each.
- Critical-path blockers flagged: FG139 (Genesis expression dispatch AV), FG140 (repository-scale ingestion crash), FG147 (general expression execution), FG148 (Genesis repo ingestion), FG149 (snapshot export), FG150 (snapshot replay), FG171 (full CTest campaign zero unexplained failures).

---

## Disposition summary

| Status | Gates | Meaning |
|--------|-------|---------|
| CERTIFIED | 0 | No gate yet has complete executable evidence on this shell |
| IMPLEMENTED / BUILT / TESTED | many | Source exists; some compiled/targeted; runtime unverified |
| UNVERIFIED | most | Cannot execute Windows x64 MASM / GPU in this Linux shell |
| BLOCKED | FG139, FG140, FG147–FG150, FG171 | Critical crashes or missing GPU prevent certification |
| HELD | FG180 (release), certification overall | Production certification held per R27/R28/PROMOTE=0 |

Certification remains **HELD** until the critical-path blockers are resolved with executable evidence on the target Windows x64 + R9700 platform. This document is the authoritative acceptance ledger; it does not itself constitute certification.


---


---


---


---
