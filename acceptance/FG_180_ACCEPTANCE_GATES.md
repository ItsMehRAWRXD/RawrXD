# RawrXD — 180 Production Acceptance Gates (FG001–FG180)

**Repository:** ItsMehRAWRXD/RawrXD — branch `codex/reap-production-closure`\
**Audit date:** 2026-12-18\n**Product:** RawrXD v3.0 native Win32 AI development environment\n**Status:** Framework definition — gates require executable evidence\n\nThis document supplies the missing individual acceptance gate entries (FG001–FG180) for the 18-domain, 6-batch production closure framework. Every gate is tied to an executable acceptance condition and an evidence artifact. Gates are grouped into six batches of 30, with ten gates per domain.

Each gate carries a target acceptance level (L0–L10):

| Level | Meaning |
|-------|---------|
| L0 | Requirements documented |
| L1 | Implementation exists |
| L2 | Source compiles |
| L3 | Executable links |
| L4 | Isolated runtime tests pass |
| L5 | Independent correctness tests pass |
| L6 | Integrated production path passes |
| L7 | Failure recovery and rollback pass |
| L8 | Stress and performance acceptance passes |
| L9 | Independent clean installation passes |
| L10 | Production release certified |

A gate is **verified** only when its acceptance condition is demonstrated with an attached evidence artifact (receipt, log, test output, install manifest). Subjective engineering estimates do not count.

---

## Batch 1 — Foundation closure (FG001–FG030)

### Domain 01 — Application lifecycle (FG001–FG010)

**FG001** `rawrxd` executable builds from source
- Acceptance: `cmake --build` produces `bin/rawrxd.exe` (Win32) / `bin/rawrxd` (Linux) with no errors or warnings treated as errors.
- Evidence: build log showing the `rawrxd` target compiled and linked successfully; `file bin/rawrxd.exe` confirms a PE/x64 executable.
- Level: L3 (links)

**FG002** `rawrxd` starts and reaches a usable main window without crash
- Acceptance: launching `rawrxd` with no arguments opens the main IDE window, paints the menu/toolbar/sidebar, and remains responsive for at least 60 seconds with no access violation or unhandled exception.
- Evidence: process start timestamp, window-handle creation, 60-second liveness poll, clean exit code on close.
- Level: L4 (isolated runtime)

**FG003** `rawrxd` shutdown is clean and releases all handles
- Acceptance: closing the main window (Alt+F4 and close button) terminates the process, releases GPU/CPU memory, closes file handles, and returns exit code 0 within 10 seconds.
- Evidence: shutdown trace, Process Explorer-style handle leak check, exit code 0.
- Level: L4 (isolated runtime) + L7 (recovery)

**FG004** Secondary entry points build: `rawrxd-serve`, `RawrXD-Win32IDE`, `RawrXD-LSPServer`
- Acceptance: all secondary production executables listed in the CMake target inventory compile and link; none are silently dropped by a missing-file condition.
- Evidence: build log listing each target and its output binary.
- Level: L3 (links)

**FG005** No mandatory executable is conditionally excluded by a missing source file
- Acceptance: auditing the CMake `EXISTS(...)` conditions shows no production target (rawrxd, RawrXD-Win32IDE, RawrXD-LSPServer, Deep2 engine binaries) is skipped because a source file is absent. Any EXCLUDE_FROM_ALL target is intentional and documented.
- Evidence: CMake audit report enumerating every conditional target and its inclusion rationale.
- Level: L2/L3

**FG006** Version reconciliation: product version (3.0) matches build/CMake version
- Acceptance: `rawrxd --version` and the CMake `project()` version agree; the `RawrXD-ModelLoader` / `Deep2Engine` project-identifier mismatch in the root CMakeLists is resolved or documented as intentional.
- Evidence: `rawrxd --version` output, CMake version line, side-by-side comparison.
- Level: L0/L1 (documented)

**FG007** CRT configuration is consistent across the IDE and any zero-CRT core
- Acceptance: the global dynamic CRT (`/MD`) does not break a zero-CRT native core; any zero-CRT executable builds and runs independently without CRT dependency conflicts.
- Evidence: linker dependency listing (`dumpbin /dependents` or `ldd`) showing CRT usage per executable; zero-CRT core runs standalone.
- Level: L3 (links)

**FG008** Application accepts a project/workspace path argument and opens it
- Acceptance: `rawrxd <path>` loads the path as a workspace and populates the file explorer/symbol index without crashing.
- Evidence: launch with a sample repo path, file tree populated, no crash.
- Level: L4

**FG009** Application headless mode starts for CI/automation
- Acceptance: a `--headless` or equivalent non-GUI mode initializes the backend (AIIntegrationHub, model loader) without requiring a display/GPU, suitable for CI runners.
- Evidence: headless launch log, backend initialized, exit code 0.
- Level: L4

**FG010** Application reports build provenance and commit
- Acceptance: `rawrxd --version` / `--about` reports the source commit, build date, and configuration (Debug/Release, CRT, architecture).
- Evidence: about dialog text or CLI output showing commit SHA and build metadata.
- Level: L0/L1


### Domain 02 — Native editor (FG011–FG020)

**FG011** Editor opens a text file and renders it correctly
- Acceptance: opening a source file (C/C++/Python/etc.) displays its contents with correct line numbers, wrapping, and scroll position; no garbled rendering.
- Evidence: screenshot or automated UI check of file contents matching the source bytes.
- Level: L4

**FG012** Editor edits a large source file (>1 MB) without freezing
- Acceptance: loading and typing in a multi-megabyte source file remains responsive (frame budget maintained, no UI thread block >200 ms).
- Evidence: timing log of open/edit operations on a large file, UI responsiveness metric.
- Level: L4 + L8 (performance)

**FG013** Editor supports undo/redo across edits
- Acceptance: multiple text edits can be undone and redone, restoring the document exactly; undo history persists across the editing session.
- Evidence: before/after document hash after edit → undo → redo cycle.
- Level: L4

**FG014** Editor syntax highlighting works for at least C/C++ and Python
- Acceptance: opening `.cpp`, `.h`, `.py` files applies language-specific colorization; unknown extensions fall back to plain text without crashing.
- Evidence: highlighting present on sample files; plain-text fallback verified.
- Level: L4

**FG015** Editor find/replace operates across the current document
- Acceptance: `Ctrl+F` finds all occurrences; `Ctrl+H` replaces occurrences; replace-all count matches; no crash on empty search or regex errors.
- Evidence: find/replace operation log with match counts.
- Level: L4

**FG016** Editor multiple cursors / selection editing works
- Acceptance: adding secondary carets and typing applies the same edit at every cursor; removing carets returns to single-caret mode.
- Evidence: multi-caret edit log showing identical text inserted at each position.
- Level: L4

**FG017** Editor line endings and encoding are handled
- Acceptance: files with CRLF and LF endings open without corruption; UTF-8 with BOM and without BOM both decode correctly.
- Evidence: hex dump or byte-compare of re-saved file matching original encoding.
- Level: L4

**FG018** Editor tab management opens/closes multiple files
- Acceptance: opening several files creates separate tabs; closing a tab removes it; switching tabs restores the previous caret position and scroll.
- Evidence: tab open/close/switch sequence with caret restoration check.
- Level: L4

**FG019** Editor does not leak memory across open/close cycles
- Acceptance: opening and closing 50 files in sequence does not grow process memory beyond a bounded threshold.
- Evidence: memory sample before/after the cycle, delta within threshold.
- Level: L7/L8 (leak)

**FG020** Editor is implemented natively (Win32), not dependent on Qt
- Acceptance: the editor executable links only against Win32/CRT/Vulkan (as applicable), with no Qt DLL dependency; `dumpbin /dependents` confirms absence of Qt modules.
- Evidence: dependency listing showing no Qt5/Qt6 DLLs.
- Level: L3 (native)


### Domain 03 — Workspace management (FG021–FG030)

**FG021** Workspace opens a folder and indexes its file tree
- Acceptance: selecting a folder populates the workspace explorer with all files/folders; nested directories expand/collapse; file count matches the filesystem.
- Evidence: file-tree listing compared to `dir -r` / `find` output.
- Level: L4

**FG022** Workspace scales to a large repository without crashing
- Acceptance: opening a repository with >10,000 files completes indexing and remains responsive; no access violation or out-of-memory.
- Evidence: index completion log on a large repo, peak memory, no crash.
- Level: L4 + L8 (stress)

**FG023** Workspace saves and restores open files on restart
- Acceptance: reopening the IDE restores the previously open files, caret positions, and scroll offsets.
- Evidence: session file contents, restored file list after restart.
- Level: L6 (integrated)

**FG024** Workspace file watcher detects external changes
- Acceptance: modifying a file outside the IDE triggers a reload prompt or automatic reload without crashing.
- Evidence: external edit + IDE reload confirmation.
- Level: L4

**FG025** Workspace excludes binary/large files from text indexing
- Acceptance: `.exe`, `.dll`, `.gguf`, images are not opened as text; the indexer skips them gracefully.
- Evidence: indexer log showing skipped binary files, no decode errors.
- Level: L4

**FG026** Workspace supports multiple named workspaces with switching
- Acceptance: creating/saving a workspace, switching to another, and switching back preserves each workspace's state independently.
- Evidence: workspace switch log with distinct file sets per workspace.
- Level: L4

**FG027** Workspace settings persist across restarts
- Acceptance: theme, font size, editor options, and workspace paths are saved and restored on restart.
- Evidence: settings values before and after restart match.
- Level: L4

**FG028** Workspace does not require developer-specific absolute paths
- Acceptance: workspace config uses relative paths or user-expandable variables (`%USERPROFILE%`, `${workspaceFolder}`); moving the workspace to another machine opens it.
- Evidence: config file inspected for hardcoded machine-specific paths; none found.
- Level: L9 (installation)

**FG029** Workspace state is recoverable after an abnormal exit
- Acceptance: after a crash/kill, the next start offers to recover unsaved edits from the last autosave/session snapshot.
- Evidence: kill -9 test, recovery prompt on next start, unsaved edit restored.
- Level: L7 (recovery)

**FG030** Workspace integrates with the model/inference backends
- Acceptance: opening a workspace initializes the AIIntegrationHub and offers model selection without requiring a restart.
- Evidence: workspace-open log shows AIIntegrationHub initialized, model dropdown populated.
- Level: L6 (integrated)


## Batch 2 — Professional IDE closure (FG031–FG060)

### Domain 04 — IDE user interface (FG031–FG040)

**FG031** Main menu and toolbar are fully wired
- Acceptance: File/Edit/View/Workspace/AI/Help menus open and each item either performs its action or is visibly disabled; no orphaned menu items crash on click.
- Evidence: menu click-through log, every reachable item exercised.
- Level: L4

**FG032** Sidebar panels (explorer, search, AI chat, agent) open and close
- Acceptance: toggling each sidebar panel shows/hides it; layout persists; no layout corruption after repeated toggles.
- Evidence: panel visibility log before/after toggle.
- Level: L4

**FG033** Status bar shows accurate state (file, line/col, encoding, mode)
- Acceptance: status bar updates on file open, caret move, and mode change; values match the editor state.
- Evidence: status-bar text captured at known caret positions.
- Level: L4

**FG034** Theme switching (light/dark) applies immediately
- Acceptance: selecting a theme repaints all UI elements without restart; contrast remains readable.
- Evidence: before/after UI color sample.
- Level: L4

**FG035** Keyboard shortcuts are configurable and functional
- Acceptance: core shortcuts (Ctrl+N/O/S, Ctrl+F, Ctrl+P, F5) trigger the expected actions; custom shortcuts can be assigned and persist.
- Evidence: shortcut invocation log.
- Level: L4

**FG036** Dialogs (open file, save, settings) are modal and dismissible
- Acceptance: opening and canceling/confirming each dialog returns to the main window without blocking or crashing.
- Evidence: dialog open/close sequence for each dialog type.
- Level: L4

**FG037** Notifications/toasts appear and auto-dismiss
- Acceptance: build/AI/system notifications surface non-blockingly and dismiss after a timeout or user action.
- Evidence: notification display/dismiss log.
- Level: L4

**FG038** High-DPI / scaling support on Windows
- Acceptance: the IDE renders correctly at 100%, 125%, 150%, 200% display scaling without clipped text or misaligned controls.
- Evidence: UI layout captured at each scale factor.
- Level: L4

**FG039** UI is responsive under background AI generation
- Acceptance: while Deep2/Genesis generates tokens in the background, the UI remains responsive (no freeze >200 ms).
- Evidence: UI frame-time log during active generation.
- Level: L4 + L8

**FG040** No Qt dependency anywhere in the UI shell
- Acceptance: `dumpbin /dependents` / `ldd` on all UI executables shows no Qt5/Qt6 libraries; the shell is Win32-native.
- Evidence: dependency listing with zero Qt modules.
- Level: L3


### Domain 05 — Language intelligence (FG041–FG050)

**FG041** Symbol index builds for the open workspace
- Acceptance: opening a workspace triggers indexing of classes, functions, methods, and variables; symbol count > 0 for a non-empty codebase.
- Evidence: indexer log with symbol counts per language.
- Level: L4

**FG042** Go-to-definition resolves for indexed symbols
- Acceptance: `F12` / right-click "Go to Definition" on a symbol jumps to its declaration; incorrect/missing symbols report "not found" rather than crashing.
- Evidence: jump-to-definition log with target file/line for known symbols.
- Level: L4

**FG043** Find-references lists all usages of a symbol
- Acceptance: "Find References" on a function/method returns all call sites within the workspace; results are clickable and navigate correctly.
- Evidence: reference list compared against an independent grep count.
- Level: L4

**FG044** Rename symbol updates all references
- Acceptance: renaming a symbol updates every reference across files; the project still compiles after rename (for a self-contained test file).
- Evidence: before/after reference count, build succeeds post-rename.
- Level: L5 (correctness)

**FG045** Code completion suggests symbols contextually
- Acceptance: triggering completion (`Ctrl+Space`) in an identifier position offers relevant symbols from the current scope; ranking is stable.
- Evidence: completion suggestion list for a known context.
- Level: L4

**FG046** Diagnostics highlight syntax and semantic errors
- Acceptance: opening a file with deliberate errors underlines them and lists them in the problems panel; fixing an error clears the diagnostic.
- Evidence: diagnostic panel contents before and after fix.
- Level: L4

**FG047** Hover tooltips show symbol signatures/documentation
- Acceptance: hovering a symbol displays its type/signature and any available doc comment.
- Evidence: hover tooltip text captured for a known symbol.
- Level: L4

**FG048** Outline view shows file structure (classes, functions)
- Acceptance: the outline panel lists top-level symbols in the current file in document order; selecting one navigates to it.
- Evidence: outline listing vs. file structure.
- Level: L4

**FG049** Semantic search finds conceptually related code
- Acceptance: a natural-language query returns relevant files/symbols from the workspace (backed by the vector/semantic index where available).
- Evidence: query result list with relevance ranking.
- Level: L5 (correctness)

**FG050** Language intelligence degrades gracefully for unsupported languages
- Acceptance: opening an unrecognized file type shows plain text with no crash; indexing logs "unsupported language" and continues.
- Evidence: unsupported-file open log, no crash, continued indexing.
- Level: L4


### Domain 06 — Build and compiler (FG051–FG060)

**FG051** Native compiler target builds a sample C++ project
- Acceptance: the bundled native compiler (`RawrEngine` / `RawrXD-Generate` / dedicated compiler target) compiles a Hello-World C++ source to an executable.
- Evidence: compiler invocation log and produced executable.
- Level: L3/L4

**FG052** Compiler diagnostics are accurate and actionable
- Acceptance: compiling source with deliberate errors produces diagnostics with correct file/line/column and a descriptive message; no spurious cascading errors.
- Evidence: diagnostic output compared against expected errors.
- Level: L5 (correctness)

**FG053** Build status is reported to the IDE
- Acceptance: starting a build from the IDE updates a build panel with progress, success/failure, and error count; double-clicking an error navigates to source.
- Evidence: build panel log and error-navigation test.
- Level: L6 (integrated)

**FG054** Incremental build only recompiles changed files
- Acceptance: touching one source file and rebuilding recompiles only that file and its dependents, not the whole project.
- Evidence: build log showing compile-unit scope.
- Level: L4

**FG055** Build can be cancelled mid-operation
- Acceptance: clicking cancel stops the compiler subprocess and returns to idle without leaving orphan processes.
- Evidence: cancel-during-build log, process tree check for orphans.
- Level: L4

**FG056** CMake configuration step succeeds for the RawrXD project
- Acceptance: `cmake -S . -B build` configures without fatal errors on the target platform; all required packages (Vulkan, etc.) are found or gracefully optional.
- Evidence: CMake configure output.
- Level: L3

**FG057** Build output artifacts are placed in a predictable location
- Acceptance: executables and libraries land in `bin/` / `lib/` under the build directory as declared by CMake output variables.
- Evidence: `find build/bin -type f` matching declared outputs.
- Level: L3

**FG058** Release build enables security hardening
- Acceptance: release binaries are built with `/GS`, `/DYNAMICBASE`, `/NXCOMPAT` (MSVC) or equivalent hardening flags.
- Evidence: compile/link flag inspection or `dumpbin /headers` showing DYNAMICBASE/NXCOMPAT.
- Level: L3

**FG059** MASM assembly kernels assemble and link with C++
- Acceptance: `.asm` files (MASM) in the project assemble with `ml64.exe` and link into the final executable without symbol conflicts.
- Evidence: MASM assemble + link log.
- Level: L3

**FG060** Build is reproducible on a clean checkout
- Acceptance: a fresh `cmake configure + build` from a clean checkout produces identical executable hashes (given the same toolchain).
- Evidence: two clean builds, SHA-256 comparison of key executables.
- Level: L9 (installation)


## Batch 3 — Native inference closure (FG061–FG090)

### Domain 09 — Model infrastructure (FG061–FG070)

**FG061** GGUF model loader parses a GGUF file header and tensors
- Acceptance: `gguf_inspector` / model loader reads a GGUF file, reports architecture, quantization, tensor count, and metadata without crashing.
- Evidence: inspector output for a known GGUF (e.g. phi3/Q4_K).
- Level: L4

**FG062** Model loader supports multiple quantizations (Q4_K, Q8_0, Q2_K, FP16)
- Acceptance: loading models of each supported quantization succeeds and reports the correct tensor data type.
- Evidence: load log per quantization.
- Level: L4

**FG063** Model catalog lists available local models
- Acceptance: the model dropdown/catalog enumerates GGUF files from the models directory; selecting one loads it.
- Evidence: catalog listing and load confirmation.
- Level: L4

**FG064** Model switching does not require an application restart
- Acceptance: unloading model A and loading model B in the same session succeeds; inference on B produces tokens.
- Evidence: model-switch log with two successful inference runs.
- Level: L6 (integrated)

**FG065** Model load failure is reported without crashing
- Acceptance: pointing the loader at a non-GGUF or corrupted file produces a clear error and returns to idle.
- Evidence: corrupted-file load attempt, error message, process still alive.
- Level: L4

**FG066** Model file integrity is verified (hash/size)
- Acceptance: loading a model checks its SHA-256/size against a manifest and rejects mismatches.
- Evidence: tampered-file load rejected with integrity error.
- Level: L4

**FG067** Model download/cache (if used) resumes interrupted transfers
- Acceptance: a partial model download can be resumed rather than restarted from zero.
- Evidence: interrupted-download resume log showing bytes already transferred.
- Level: L4

**FG068** Model memory is released on unload
- Acceptance: unloading a model returns its allocated RAM/VRAM to the system; no residual allocation.
- Evidence: memory delta before load / after unload ≈ 0.
- Level: L7 (teardown)

**FG069** Model path is configurable, not hardcoded to a developer machine
- Acceptance: the models directory is read from config/CLI and supports relative or environment-variable paths; no `G:/~dev/...` hardcoded paths.
- Evidence: config file scanned for hardcoded developer paths; none found.
- Level: L9 (installation)

**FG070** Multiple models can be resident simultaneously (within memory budget)
- Acceptance: loading two small models concurrently succeeds; each can run inference independently.
- Evidence: dual-model load + interleaved inference log.
- Level: L4


### Domain 10 — Deep2 inference (FG071–FG080)

**FG071** Deep2 engine builds and links
- Acceptance: `Deep2Engine` (and related Deep2 binaries) compile and link; Vulkan backend found or gracefully disabled.
- Evidence: Deep2 build log.
- Level: L3

**FG072** Deep2 loads a GGUF model and tokenizes input
- Acceptance: feeding a prompt string produces a token ID sequence matching the model's tokenizer; detokenization returns the original text.
- Evidence: tokenize/detokenize round-trip log.
- Level: L4

**FG073** Deep2 executes a complete forward pass (CPU path)
- Acceptance: running inference to completion on CPU produces a logits distribution and a sampled token for a short prompt; all transformer layers execute.
- Evidence: CPU inference log with generated token.
- Level: L4

**FG074** Deep2 completes all 24 layers of a 24-layer model (GPT-OSS path)
- Acceptance: layer routing shows all 24/24 layers executed (no early termination at layer 16); layer completion ticks recorded.
- Evidence: layer-execution receipt showing 24/24 layers.
- Level: L5 (correctness)

**FG075** Deep2 delivers actual generated tokens (not just layer routing)
- Acceptance: a multi-token generation returns a coherent completion string; tokens are delivered to the caller/streamer.
- Evidence: generated output string for a known prompt.
- Level: L5

**FG076** Deep2 decode loop sustains multi-token generation
- Acceptance: generating 50+ tokens in a single decode loop without stalling or repeating; tokens-per-second measured.
- Evidence: decode log with token count and tps.
- Level: L5 + L8

**FG077** Deep2 KV-cache behaves correctly across generations
- Acceptance: continuing a conversation reuses the KV cache; generated continuation is consistent with a fresh full-context recompute.
- Evidence: KV-cache reuse log, parity between cached and recomputed continuation.
- Level: L5

**FG078** Deep2 GPU residency is measurable and bounded
- Acceptance: GPU allocation for model weights is reported; residency stays within the device memory budget; no silent CPU fallback hiding OOM.
- Evidence: GPU memory allocation log, residency percentage.
- Level: L5

**FG079** Deep2 numerical parity against an independent reference
- Acceptance: Deep2 output logits/tokens match an independent CPU reference implementation within tolerance for a fixed prompt and seed.
- Evidence: parity report (max abs diff, token match rate).
- Level: L5

**FG080** Deep2 resource teardown leaks nothing
- Acceptance: destroying the inference session releases all CPU and GPU allocations; repeated create/destroy cycles show flat memory.
- Evidence: session create/destroy cycle memory log.
- Level: L7 (teardown)


### Domain 11 — GPU and multi-GPU (FG081–FG090)

**FG081** Vulkan backend initializes on the primary GPU
- Acceptance: `VulkanDevice` enumerates physical devices, selects a GPU, creates a device and queue, and reports the device name.
- Evidence: Vulkan init log with selected GPU name.
- Level: L4

**FG082** Vulkan compute shader (GEMM) runs and produces correct results
- Acceptance: a Vulkan compute GEMM test matches a CPU reference within tolerance; shader SPIR-V deploys next to the executable.
- Evidence: GPU GEMM result vs. CPU reference.
- Level: L5

**FG083** GPU inference runs at least layers 0–16 of GPT-OSS on the R9700
- Acceptance: the reported GPU routing milestone (layers 0–16 on AMD Radeon AI PRO R9700) is reproduced with a receipt; no GPU timeouts.
- Evidence: GPU routing receipt (layers 0–16), exit code 0.
- Level: L5

**FG084** GPU inference completes all 24 layers (GPT-OSS)
- Acceptance: extending the routing to all 24 layers with successful token generation on the R9700.
- Evidence: 24/24 layer GPU receipt + generated tokens.
- Level: L5

**FG085** Multi-GPU scheduling distributes work across two GPUs
- Acceptance: with two GPUs present, layers/tensors are assigned to specific devices; `Deep2DualGpuBalancer` or equivalent reports per-device load.
- Evidence: multi-GPU layer plan log, per-GPU utilization.
- Level: L5

**FG086** Heterogeneous (CPU + GPU) scheduling is correct
- Acceptance: layers assigned to CPU execute on CPU; layers assigned to GPU execute on GPU; results match a homogeneous run.
- Evidence: device-assignment log + numerical parity with all-CPU run.
- Level: L5

**FG087** GPU device loss is detected and handled
- Acceptance: removing/disable the GPU mid-session causes a controlled error report, not a hard crash; the app falls back to CPU or exits cleanly.
- Evidence: GPU-loss injection test, error message, exit path.
- Level: L7 (recovery)

**FG088** GPU allocations are freed on session teardown
- Acceptance: destroying a GPU inference session releases all Vulkan buffers/images; `vkGetDeviceMemory` reports no leaks.
- Evidence: GPU memory leak check after teardown.
- Level: L7

**FG089** GPU shader compilation failures are reported
- Acceptance: an invalid SPIR-V/compute shader produces a clear compile error, not a silent fallback or driver crash.
- Evidence: invalid shader compile attempt + error message.
- Level: L4

**FG090** GPU inference streams tokens to the IDE with cancellation
- Acceptance: a long GPU generation can be cancelled mid-stream; tokens delivered up to the cancel point are shown; generation stops promptly.
- Evidence: stream + cancel log, token count at cancel.
- Level: L6 (integrated)


## Batch 4 — Engineering workflow closure (FG091–FG120)

### Domain 07 — Terminal and debugger (FG091–FG100)

**FG091** Integrated terminal launches a shell
- Acceptance: opening the terminal pane starts `cmd.exe`, `powershell.exe`, or `bash`; the prompt appears and accepts input.
- Evidence: terminal session log with command echo and output.
- Level: L4

**FG092** Terminal output is captured and scrollable
- Acceptance: command output appears in the terminal buffer; scrolling back shows earlier output; ANSI color codes render or are stripped gracefully.
- Evidence: output capture log for a multi-line command.
- Level: L4

**FG093** Terminal sends keystrokes to the shell
- Acceptance: typing a command and pressing Enter executes it; Ctrl+C interrupts a running command.
- Evidence: command execution + interrupt log.
- Level: L4

**FG094** Debugger launches an executable and breaks at entry
- Acceptance: starting a debug session on a built executable suspends at main/entry; registers and stack are visible.
- Evidence: debug session log showing breakpoint hit and register view.
- Level: L4

**FG095** Breakpoints can be set, hit, and cleared
- Acceptance: setting a breakpoint on a source line, running, and confirming suspension at that line; clearing it resumes execution.
- Evidence: breakpoint hit log with file/line.
- Level: L4

**FG096** Debugger inspects variables and memory
- Acceptance: while suspended, hovering/viewing a local variable shows its value; a memory view displays bytes at an address.
- Evidence: variable/memory inspection log.
- Level: L4

**FG097** Debugger step-over/step-into/step-out works
- Acceptance: each stepping command advances execution by the expected granularity without skipping or re-entering lines incorrectly.
- Evidence: step sequence log with line numbers.
- Level: L4

**FG098** Debugger call stack is navigable
- Acceptance: the stack pane lists frames; selecting a frame shows its locals and source location.
- Evidence: stack-frame navigation log.
- Level: L4

**FG099** Debugger session terminates cleanly
- Acceptance: stopping the debugger detaches or terminates the target without leaving a zombie process.
- Evidence: process check after debug stop; no orphan.
- Level: L4

**FG100** Terminal and debugger work without a GPU
- Acceptance: terminal launch and debug session succeed on a headless/CI machine with no GPU detected.
- Evidence: headless terminal/debug log.
- Level: L4


### Domain 08 — Git and collaboration (FG101–FG110)

**FG101** Git status is shown for the open workspace
- Acceptance: the IDE reports modified/added/deleted/untracked files for a Git-backed workspace.
- Evidence: Git status panel output vs. `git status --porcelain`.
- Level: L4

**FG102** Git diff is viewable in-editor
- Acceptance: opening a changed file shows inline diff markers or a diff view; diff hunks are accurate.
- Evidence: diff view vs. `git diff` output.
- Level: L4

**FG103** Git commit can be authored from the IDE
- Acceptance: staging files, entering a commit message, and committing produces a new Git commit visible in `git log`.
- Evidence: commit hash and message in `git log`.
- Level: L4

**FG104** Git push/pull with remote authentication
- Acceptance: push/pull to a configured remote succeeds (or reports a clear auth error when credentials are absent); no crash on network failure.
- Evidence: push/pull log, auth-error message when applicable.
- Level: L4

**FG105** Branch create/switch/delete works
- Acceptance: creating a branch, switching between branches, and deleting a branch reflect in `git branch` output and the IDE branch picker.
- Evidence: branch operations log.
- Level: L4

**FG106** Merge conflict is detected and presented
- Acceptance: a merge that conflicts lists conflicted files and opens a conflict editor; aborting the merge restores the pre-merge state.
- Evidence: conflict detection log + abort verification.
- Level: L4

**FG107** Git operations do not block the UI
- Acceptance: long Git operations (clone, fetch, rebase) run off the UI thread; the IDE remains responsive.
- Evidence: UI frame-time log during a long Git operation.
- Level: L4

**FG108** Git integration degrades gracefully for non-Git folders
- Acceptance: opening a folder without a `.git` shows "no version control" rather than crashing or repeatedly erroring.
- Evidence: non-Git folder open log, no repeated errors.
- Level: L4

**FG109** AI-authored changes are tracked as Git commits
- Acceptance: when the agentic engine edits files, those edits are recorded as Git commits with a message identifying the AI author.
- Evidence: commit log showing AI-authored commits.
- Level: L6 (integrated)

**FG110** AI-authored changes can be reverted via Git
- Acceptance: `git revert` of an AI commit restores the prior state; the IDE reflects the revert.
- Evidence: revert commit log + workspace file state check.
- Level: L7 (rollback)

### Domain 13 — Agentic engineering (FG111–FG120)

**FG111** Agentic planner produces a decomposable plan
- Acceptance: given an engineering objective, the agentic planner emits an ordered list of discrete, executable steps (research, read, edit, build, test, verify).
- Evidence: plan JSON/log with ordered step list.
- Level: L4

**FG112** Agentic executor runs a step and reports success/failure
- Acceptance: executing a planned step (e.g., open a file, apply an edit) returns a structured result; failures are caught and reported, not swallowed.
- Evidence: executor step result log.
- Level: L4

**FG113** Agentic research reads and summarizes source files
- Acceptance: the research step reads relevant files from the workspace and produces a summary used by later steps; no crash on large or binary files.
- Evidence: research summary log with source file references.
- Level: L4

**FG114** Agentic editing produces reviewable, grounded modifications
- Acceptance: the edit step proposes file changes tied to research findings; each change is a well-formed edit (not arbitrary corruption).
- Evidence: proposed edit diff before application.
- Level: L5

**FG115** Agentic verification runs independent checks
- Acceptance: after an edit, the verifier compiles and/or runs tests against the changed code; a correct edit passes, an incorrect edit is flagged.
- Evidence: verification pass/fail log with test results.
- Level: L5

**FG116** Agentic revision corrects an incorrect candidate
- Acceptance: when verification fails, the agent revises the candidate and re-verifies; the corrected version passes where the original failed.
- Evidence: revision cycle log showing failure → revision → pass.
- Level: L5

**FG117** Agentic memory persists lessons across tasks
- Acceptance: knowledge gained from one task (what fix worked, what pattern applies) is stored and reused in a subsequent task.
- Evidence: memory write + later reuse log.
- Level: L4

**FG118** Agentic engineering is bounded and terminates
- Acceptance: the agent loop has a maximum iteration/time budget and terminates with a result or a "could not complete" report rather than running forever.
- Evidence: budget enforcement log, termination confirmed.
- Level: L4

**FG119** Agentic tool authority is scoped and auditable
- Acceptance: each tool call (file write, build, process spawn) is authorized, logged, and reversible; the agent cannot perform out-of-scope destructive actions.
- Evidence: tool-call audit log with authorization decisions.
- Level: L5

**FG120** Full agentic pipeline passes on an unfamiliar assignment
- Acceptance: an end-to-end run (plan → research → edit → verify → revise → persist) on an unfamiliar engineering task produces a correct, reviewable outcome.
- Evidence: end-to-end agentic run log with verified final result.
- Level: L6


## Batch 5 — Intelligence closure (FG121–FG150)

### Domain 12 — AI assistant and Copilot (FG121–FG130)

**FG121** Copilot chat panel opens and accepts prompts
- Acceptance: the AI chat panel is visible, accepts a text prompt, and submits it to the backend without crashing.
- Evidence: chat submission log with prompt echoed.
- Level: L4

**FG122** Copilot receives a grounded model response
- Acceptance: sending a coding question returns a text response from the connected model (Deep2/local or configured remote); response is not an empty placeholder.
- Evidence: model response text captured.
- Level: L4

**FG123** Copilot responses are reviewable before application
- Acceptance: suggested code changes appear as a diff/preview; the user must explicitly accept or reject; nothing is applied silently.
- Evidence: diff preview shown, accept/reject buttons present.
- Level: L6 (integrated)

**FG124** Accepted Copilot edits are applied to the file
- Acceptance: accepting a suggested edit writes the change to the buffer/file; the file is marked dirty.
- Evidence: before/after file content hash.
- Level: L4

**FG125** Rejected Copilot edits leave the file unchanged
- Acceptance: rejecting a suggestion results in no modification to the file.
- Evidence: file hash unchanged after reject.
- Level: L4

**FG126** Copilot context includes the open file/selection
- Acceptance: the prompt sent to the model includes the current file content or selected range (user-consented), making answers grounded.
- Evidence: logged prompt contains open-file excerpt.
- Level: L4

**FG127** Copilot conversation history persists across sessions
- Acceptance: chat messages are saved and restored on restart; previous turns are visible.
- Evidence: session file with chat transcript, restored on restart.
- Level: L4

**FG128** Copilot can be cancelled mid-response
- Acceptance: stopping a generation halts token streaming; partial response is retained or discardable.
- Evidence: cancel-during-response log.
- Level: L4

**FG129** Copilot works offline with a local model
- Acceptance: with no network, Copilot still answers using a locally loaded GGUF model via Deep2.
- Evidence: offline chat log, local model used.
- Level: L6

**FG130** Copilot switches models without restart
- Acceptance: changing the model in the Copilot settings and sending a new prompt uses the newly selected model.
- Evidence: model-switch + response log showing new model.
- Level: L6


### Domain 14 — REAP and failure handling (FG131–FG140)

**FG131** REAP detects a crash/access violation in a subprocess
- Acceptance: a deliberately crashing component triggers REAP's failure detector (SEH/vectored exception handler) and records the fault.
- Evidence: crash injection + REAP detection log.
- Level: L4

**FG132** REAP captures a failure report with context
- Acceptance: the report includes the faulting module, address, stack trace, and system state at failure time.
- Evidence: failure report file contents.
- Level: L4

**FG133** REAP attempts bounded automatic repair
- Acceptance: after a detected failure, REAP applies a bounded repair (restart component, reload file, rollback edit) within a fixed attempt limit.
- Evidence: repair attempt log with attempt count and outcome.
- Level: L5

**FG134** REAP repair does not loop infinitely
- Acceptance: repeated failures converge to a safe state (disable component, fall back, or report unrecoverable) rather than endless retry.
- Evidence: failure loop test showing termination after N attempts.
- Level: L7

**FG135** Rollback restores the pre-failure state
- Acceptance: rolling back a failed AI edit or build restores files to their last known-good state (via transaction journal or Git).
- Evidence: file hash before failure = hash after rollback.
- Level: L7

**FG136** Rollback is atomic across multiple files
- Acceptance: a multi-file change rolled back restores all files together; no partial rollback leaves the workspace inconsistent.
- Evidence: multi-file rollback consistency check.
- Level: L7

**FG137** Watchdog detects a hung component
- Acceptance: a component that stops responding is detected by the watchdog within a timeout and reported/restarted.
- Evidence: hang injection + watchdog restart log.
- Level: L4

**FG138** REAP reports recovery status to the user
- Acceptance: after a failure+recovery, the IDE shows a notification summarizing what failed and what was recovered.
- Evidence: recovery notification text captured.
- Level: L4

**FG139** Genesis expression-dispatch access violation is eliminated
- Acceptance: executing a Genesis expression that previously crashed now either evaluates correctly or returns a controlled error; zero access violations in expression dispatch.
- Evidence: expression-dispatch test suite, crash count = 0.
- Level: L5 (critical blocker)

**FG140** Repository-scale ingestion completes without crash
- Acceptance: ingesting a large workspace/repository (>10k files) through Genesis/REAP completes with no access violation or out-of-memory.
- Evidence: ingestion log on large repo, file count processed, no crash.
- Level: L5 + L8 (critical blocker)


### Domain 15 — Genesis intelligence (FG141–FG150)

**FG141** Genesis knowledge acquisition runs on a new subject
- Acceptance: feeding Genesis unfamiliar documentation/source produces a stored semantic representation (knowledge graph or vector index).
- Evidence: acquisition log, stored knowledge artifacts.
- Level: L4

**FG142** Genesis persists knowledge to disk
- Acceptance: acquired knowledge survives a restart; re-querying the subject after restart returns the learned answer.
- Evidence: restart + re-query log.
- Level: L4

**FG143** Genesis cold-restores independently
- Acceptance: after a full process restart, Genesis reloads its persisted knowledge without re-acquiring from source.
- Evidence: cold-start log showing knowledge loaded from disk.
- Level: L4

**FG144** Genesis answers a learned question correctly
- Acceptance: asking about a learned subject returns an answer consistent with the stored knowledge.
- Evidence: Q&A log, answer verified against source.
- Level: L5

**FG145** Genesis abstains on unknown subjects
- Acceptance: asking about a subject not in its knowledge returns "I don't know" / abstention rather than a hallucinated answer.
- Evidence: unknown-subject query + abstention response.
- Level: L5

**FG146** Genesis performs bounded compositional reasoning
- Acceptance: combining two learned facts to answer a third, within a bounded reasoning depth, produces the correct derived answer.
- Evidence: compositional query + derived answer verified.
- Level: L5

**FG147** Genesis synthesizes bounded native code
- Acceptance: given a small, well-defined specification, Genesis generates a C/C++ function that compiles and passes unit checks.
- Evidence: generated code + unit test results (e.g., 10,064 checks reported, re-verified).
- Level: L5

**FG148** Genesis general expression execution is unblocked
- Acceptance: the expression-dispatch crash (FG139) is fixed; arbitrary expressions in the supported dialect evaluate without access violation.
- Evidence: expression evaluation test suite, zero crashes.
- Level: L5 (critical blocker)

**FG149** Genesis synthesis snapshot exports to a file
- Acceptance: a synthesis session produces a snapshot file (code + metadata + verification results) that can be inspected.
- Evidence: snapshot file present and readable.
- Level: L5 (critical blocker)

**FG150** Genesis snapshot replay deterministically reproduces results
- Acceptance: replaying an exported snapshot on a clean state reproduces the same synthesis output; no non-determinism.
- Evidence: two replay runs, identical output hashes.
- Level: L5 (critical blocker)


## Batch 6 — Production convergence (FG151–FG180)

### Domain 16 — RAMF and persistent state (FG151–FG160)

**FG151** RAMF (rawrxd_state_mmf / shared memory) maps and unmaps cleanly
- Acceptance: creating a memory-mapped state file, writing state, and unmapping succeeds; the file persists on disk.
- Evidence: mmf create/write/unmap log, file present.
- Level: L4

**FG152** RAMF persists workspace state across restarts
- Acceptance: open files, caret positions, and window layout saved via RAMF are restored on restart.
- Evidence: state restore log after restart.
- Level: L4

**FG153** RAMF state survives an abnormal process exit
- Acceptance: after kill -9, the next start recovers the last RAMF-committed state (autosave point).
- Evidence: kill test + recovery log.
- Level: L7

**FG154** Concurrent RAMF readers/writers are synchronized
- Acceptance: multiple processes/threads accessing the same MMF do not corrupt state; a reader sees a consistent snapshot.
- Evidence: concurrent access log with consistency check.
- Level: L5

**FG155** RAMF size is bounded and configurable
- Acceptance: the MMF does not grow unboundedly; a max size is enforced and older state is trimmed or rotated.
- Evidence: MMF size over time remains under cap.
- Level: L4

**FG156** RAMF integrates with Genesis persistent knowledge
- Acceptance: Genesis knowledge and workspace state share a coherent persistence layer; restoring one restores the other consistently.
- Evidence: integrated restore log.
- Level: L6

**FG157** Persistent state does not leak across sessions
- Acceptance: session state from a previous project does not bleed into a new, unrelated project.
- Evidence: new-session state check shows no prior-project artifacts.
- Level: L4

**FG158** State migration handles schema changes
- Acceptance: opening a state file from an older version either migrates it or reports incompatibility without crashing.
- Evidence: old-version state file open + migration or graceful error.
- Level: L4

**FG159** Persistent state location is configurable/not hardcoded
- Acceptance: state directory is read from config/environment, supports `%APPDATA%` or a portable path beside the executable; no `G:/~dev/...` hardcoding.
- Evidence: config scanned for hardcoded paths; none found.
- Level: L9

**FG160** State teardown releases MMF handles
- Acceptance: closing the IDE unmaps all MMFs and closes file handles; no locked state files prevent restart.
- Evidence: handle check after close, files unlockable.
- Level: L7


### Domain 17 — Multimodal and Sunshine (FG161–FG170)

**FG161** Vision encoder builds and links
- Acceptance: `vision_encoder` and related multimodal sources compile and link into the build.
- Evidence: vision build log.
- Level: L3

**FG162** Image input is encoded into model-understandable tokens/embeddings
- Acceptance: feeding an image file produces an embedding tensor of the expected shape; no crash on common formats (PNG/JPEG).
- Evidence: image-to-embedding log with tensor shape.
- Level: L4

**FG163** Multimodal generation (text + image input) produces text output
- Acceptance: an image + text prompt returns a generated text completion grounded in the image content.
- Evidence: generated caption/answer for a sample image.
- Level: L4

**FG164** Image generation (text-to-image) produces a valid image file
- Acceptance: a text prompt to the image generator produces a viewable image file (PNG/etc.) of the requested size.
- Evidence: generated image file present and decodable.
- Level: L4

**FG165** Sunshine integration initializes
- Acceptance: the Sunshine world-generator / multimodal component initializes and reports readiness.
- Evidence: Sunshine init log.
- Level: L4

**FG166** Sunshine produces a deterministic output from a seed
- Acceptance: the same seed produces the same world/image output across runs.
- Evidence: two runs with same seed, identical output hash.
- Level: L5

**FG167** Multimodal input degrades gracefully when unavailable
- Acceptance: no camera/microphone/image model present → the IDE still functions; vision features report "unavailable" rather than crash.
- Evidence: multimodal-disabled run, core IDE functions intact.
- Level: L4

**FG168** Multimodal generation can be cancelled
- Acceptance: an in-flight image/text generation stops on cancel request without corrupting partial output.
- Evidence: cancel-during-generation log.
- Level: L4

**FG169** Multimodal outputs are saved to the workspace
- Acceptance: generated images/text are written to a workspace folder and appear in the file explorer.
- Evidence: generated file present in workspace tree.
- Level: L4

**FG170** Multimodal pipeline is integrated into the IDE production path
- Acceptance: a user can request a multimodal generation from the IDE UI and receive the result in the chat/editor without external tools.
- Evidence: end-to-end UI-triggered generation log.
- Level: L6


### Domain 18 — Production release (FG171–FG180)

**FG171** All mandatory production executables build in one CI pass
- Acceptance: a single CI build produces `rawrxd`, `RawrXD-Win32IDE`, `RawrXD-LSPServer`, `rawrxd-serve`, Deep2 engine binaries, and all test executables with zero failures.
- Evidence: CI build log, all target binaries present.
- Level: L3

**FG172** All mandatory automated tests pass (zero unexplained failures)
- Acceptance: the full CTest campaign runs with 0 failures and 0 missing mandatory executables; every test is classified (PASS / missing-executable-fixed / hardware-prerequisite / intentional-skip / obsolete-retired / false-positive-strengthened).
- Evidence: CTest output, classification summary, exit code 0.
- Level: L4/L5 (critical blocker)

**FG173** Native IDE daily-use workflows pass end-to-end
- Acceptance: open repo → edit → AI change → compile → debug → close/reopen completes without crash; workspace and conversations restored.
- Evidence: scripted daily-use session log.
- Level: L6

**FG174** Deep2 end-to-end inference passes (all 24 layers + tokens)
- Acceptance: GPU inference completes all layers and delivers generated tokens with numerical parity against a reference.
- Evidence: 24/24 layer receipt + parity report.
- Level: L6

**FG175** Multi-GPU execution and teardown pass
- Acceptance: dual-GPU inference runs and tears down with no leaked allocations; device recovery verified.
- Evidence: multi-GPU run log + teardown leak check.
- Level: L6

**FG176** Agentic engineering acceptance passes
- Acceptance: an unfamiliar engineering assignment is taken through the full agentic pipeline (plan → research → edit → verify → persist) with a correct outcome.
- Evidence: agentic run log with verified result.
- Level: L6

**FG177** REAP bounded recovery passes
- Acceptance: injected failures (crash, hang, OOM) are all recovered within bounded attempts with correct rollback; no infinite loops.
- Evidence: failure-injection campaign log.
- Level: L7

**FG178** Genesis intelligence integration passes
- Acceptance: Genesis runs the full intelligence pipeline on an unfamiliar objective and reuses retained knowledge after restart on a different objective.
- Evidence: end-to-end Genesis pipeline log + post-restart reuse test.
- Level: L6

**FG179** RAMF integrated persistence passes
- Acceptance: workspace state and conversation history persist across restart and survive abnormal exit; independent clean installation preserves state location.
- Evidence: restart/recovery + install-state test.
- Level: L6/L9

**FG180** Independent clean installation and distribution pass; release evidence published
- Acceptance: installing RawrXD on a machine with no developer tools/SDKs runs all core workflows; the installer/package is self-contained; release evidence (receipts, logs, hashes) is published.
- Evidence: clean-machine install log, installer artifact, published evidence index.
- Level: L9/L10

---

## Batch–gate cross-reference

| Batch | Gates | Domains | Theme |
|-------|-------|---------|-------|
| 1 | FG001–FG030 | 01 Application lifecycle, 02 Native editor, 03 Workspace management | Foundation closure |
| 2 | FG031–FG060 | 04 IDE user interface, 05 Language intelligence, 06 Build and compiler | Professional IDE closure |
| 3 | FG061–FG090 | 09 Model infrastructure, 10 Deep2 inference, 11 GPU and multi-GPU | Native inference closure |
| 4 | FG091–FG120 | 07 Terminal and debugger, 08 Git and collaboration, 13 Agentic engineering | Engineering workflow closure |
| 5 | FG121–FG150 | 12 AI assistant and Copilot, 14 REAP and failure handling, 15 Genesis intelligence | Intelligence closure |
| 6 | FG151–FG180 | 16 RAMF and persistent state, 17 Multimodal and Sunshine, 18 Production release | Production convergence |

---

## Evidence and certification notes

- **Zero unexplained failures:** Every test in the full CTest campaign must be classified per the classification table (PASS / missing-executable / compilation-failure / linkage-failure / runtime-failure / hardware-unavailable / intentional-skip / obsolete / false-positive). "Skip" without justification is not acceptable.
- **No missing mandatory executables:** `rawrxd`, `RawrXD-Win32IDE`, `RawrXD-LSPServer`, `rawrxd-serve`, and the Deep2 engine test binaries must all be generated by the build; `EXCLUDE_FROM_ALL` targets are intentional and documented only.
- **Blocker gates:** FG139 (Genesis expression dispatch), FG140 (repository ingestion), FG149–FG150 (snapshot export/replay), FG172 (full test campaign), and FG074/FG084 (24-layer GPU + token delivery) are the critical-path gates that must close before a production-readiness claim.
- **Levels are cumulative:** a gate at L6 implies L0–L5 are also satisfied for that component; a component at L3 (links) is not "complete."
- **Receipts:** hardware-dependent gates (FG083, FG084, FG085, FG174, FG175) require a signed receipt recording executable SHA-256, device, layer count, tokens produced, and exit code — following the precedent of `acceptance/reap/EP18_R9700_SEQUENTIAL_638_20261213.receipt.txt`.
