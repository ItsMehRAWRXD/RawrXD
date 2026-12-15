# B282 hidden / unfinished work census (master ledger item 02)

Generated 2026-12-08T01:12:03-05:00 (America/New_York). This census is read-only: no source file was changed and nothing was fixed. Every finding has exactly one disposition. The full records are in `hidden_work_census.json`.

## Trees

| tree | commit | scanned code files |
|---|---|---|
| pr258:rawrxd/b282-build-recovery | `133fd8488f73` | 9561 |
| pr259:rawrxd/consolidation | `2ffb88b63a72` | 10113 |
| main | `b5ff7a07313e` | 2915 |

main is included for comparison only. Each record lists the trees it appears in. Records are merged across trees by (file, category, pattern, normalized snippet), and per-tree line numbers are kept in `lines_by_tree`.

## Totals

**9245 records**: IMPLEMENTED-ELSEWHERE 126, LEGITIMATE-BY-DESIGN 350, OBSOLETE 7873, BLOCKED 27, NEEDS-WORK 869

### By category

| category | IMPLEMENTED-ELSEWHERE | LEGITIMATE-BY-DESIGN | OBSOLETE | BLOCKED | NEEDS-WORK | total |
|---|---|---|---|---|---|---|
| 01-marker | 0 | 18 | 677 | 0 | 2 | 697 |
| 02-stub-placeholder | 0 | 187 | 3281 | 17 | 110 | 3595 |
| 03-disabled-compilation | 14 | 8 | 52 | 0 | 10 | 84 |
| 04-linker-workaround | 0 | 0 | 40 | 0 | 0 | 40 |
| 05-disabled-certification | 0 | 0 | 17 | 9 | 2 | 28 |
| 06-artificial-behavior | 7 | 9 | 524 | 0 | 24 | 564 |
| 07-hidden-errors | 0 | 53 | 295 | 0 | 69 | 417 |
| 08-missing-integration | 105 | 10 | 2914 | 1 | 650 | 3680 |
| 09-backend-flag-off | 0 | 11 | 16 | 0 | 0 | 27 |
| 10-script-overwrites-source | 0 | 54 | 57 | 0 | 2 | 113 |


### By tree (a record counts once for each tree it appears in)

| tree | IMPLEMENTED-ELSEWHERE | LEGITIMATE-BY-DESIGN | OBSOLETE | BLOCKED | NEEDS-WORK | total |
|---|---|---|---|---|---|---|
| main | 67 | 28 | 3844 | 1 | 188 | 4128 |
| pr258 | 125 | 326 | 7150 | 26 | 836 | 8463 |
| pr259 | 111 | 329 | 7664 | 27 | 824 | 8955 |


### NEEDS-WORK in the RawrXD-Win32IDE-Native link closure

88 NEEDS-WORK records are compiled into a target in the transitive link closure of RawrXD-Win32IDE-Native (35 targets in pr258, 37 in pr259).


## Top 30 NEEDS-WORK, ranked by how much each blocks a full native IDE build and run

| # | id | trees | item |
|---|---|---|---|
| 1 | HWC-M0002 | pr258 | Deep2::future split implementation (FutureConsumer_*.cpp) is not listed in deep2_engine_lib, so the Native IDE link has unresolved externals (EmitExec, BindContinuation, NoteStaleGenerationRead, LogicalBytes). Called from HostFutureConsumerPrefetch_Seal.cpp:44. Fix: port 0862185c1:CMakeLists.txt. File records: HWC-00429..00432. |
| 2 | HWC-M0001 | both | engine_link_supplement.cpp: a file of fail-closed link fallbacks for engine symbols whose real TUs are absent (power telemetry off, TraceInit returns 0 per HWC-00127). The IDE links and runs, but with those features silently off. Recovery: GpuDecodeEfficiency.cpp (HWC-00396). |
| 3 | HWC-00113 | both | RAWRXD_NATIVE_IDE_EXT defaults OFF, so the full-feature ExtensionHost Native variant is never built. Win32IDE_ExtHostWire.cpp (HWC-00612) is uncompiled, and main_win32.cpp:904 RawrXD_ExtHost_HandleCmdLine is gated out. |
| 4 | HWC-00609 | pr259 | Win32IDE_BreakpointManagerUI.cpp is not compiled, so the BreakpointManagerPanel callbacks (OnBreakpointToggled x3, Deleted x2, Navigate x2, ConditionChanged, ClearAll) have callers but no linked implementation in that tree. |
| 5 | HWC-00094 | both | DAP server: native exception-filter breakpoints are not implemented (Win32IDE_DAPServer.cpp:756). |
| 6 | HWC-00122 | pr258 | Win32IDE_AgentCommands.cpp:293 has a 163-line #if 0 block of agent command handlers, disabled in the IDE TU. |
| 7 | HWC-00140 | both | RegisterCommandPaletteHotkeys(HWND) returns true without registering anything, so the palette hotkeys never register. |
| 8 | HWC-00144 | both | getGPULayerOffload() returns 0 and setGPULayerOffload() only logs. The IDE GPU-offload setting is a no-op. |
| 9 | HWC-00132 | both | VulkanCompute residency/quota getters (MoeReserved/MoeResident/MlaResident/MlaQuota/GeneralResident/GeneralQuota/WeightPinBudgetFloor; HWC-00132..00138) and pin accounting (WeightPinEvicts/Rejects, HWC-00130/00131) all return 0, so the ResidencyManager wiring is missing. |
| 10 | HWC-00129 | both | VulkanCompute::ForwardArenaReserveBytes(int) returns 0. Recovery: blob 82b4d340b644:src/deep2/vulkan_compute.cpp:252 has a 12-line real body. |
| 11 | HWC-00041 | both | OutOfCoreRuntime.hpp is a stub header with minimal stub types (pr258), and size() returns 0 (pr259, HWC-00126). It is in the IDE closure. |
| 12 | HWC-00043 | both | ProductionProfiler.hpp is a stub header for per-token production profiling. It is in the IDE closure. |
| 13 | HWC-00052 | both | PlacementPlan.cpp:185 auto planner is a stub that calls AutoPlanner (execution_policy). |
| 14 | HWC-00128 | both | ToroidalKVCache::divertTokens ignores all parameters and returns true (engine_subsystems.cpp:248). |
| 15 | HWC-00048 | both | QuantParityRegistry: the MLA primitive (MlaDecompressFwd) is required but unimplemented. It is honestly reported, but it blocks MLA-model parity (HWC-00044..00050). |
| 16 | HWC-00006 | both | include/vulkan/vulkan.h is a stub with no vk* entry points. CMake has to work around it (CMakeLists:780/967; HWC-00009), which is a risk of compiling against the stub. |
| 17 | HWC-00206 | both | Legacy src/vulkan_compute.cpp discards VkResult: vkWaitForFences:1451, vkBindBufferMemory:626/4779, vkEnumeratePhysicalDevices:373-406, vkResetFences (HWC-00198..00207). |
| 18 | HWC-00180 | both | src/deep2/vulkan_compute.cpp discards VkResult: vkWaitForFences:8770/9243, vkEndCommandBuffer:9731, vkEnumerateDeviceExtensionProperties:383/386, vkResetDescriptorPool (HWC-00178..00185). |
| 19 | HWC-00211 | both | Win32IDE_LSPClient.cpp has empty catch(...) blocks (604 and others), so LSP failures are swallowed in the IDE. |
| 20 | HWC-00208 | pr258 | ExtensionManifestLoader.cpp:30 has an empty catch, so malformed extension manifests are silently dropped. |
| 21 | HWC-00210 | pr258 | Empty catches in Win32IDE_FileOps.cpp:1293, Win32IDE_PromptTemplates.cpp:46 (HWC-00212) and Win32IDE_AgentStepTimeline.cpp:62 (HWC-00209). |
| 22 | HWC-00143 | both | Win32IDE::isLicenseValid() always returns true, and activateLicense() ignores its key. |
| 23 | HWC-00139 | both | Win32IDE::isAirgapped() always returns true, and the status box hardcodes "Network egress: BLOCKED". |
| 24 | HWC-00093 | pr258 | Audit dashboard prints "SSO / SAML / OIDC: NOT IMPLEMENTED". |
| 25 | HWC-00643 | all | tests/CMakeLists.txt (and src/CMakeLists.txt, HWC-00357) is never add_subdirectory()-ed, so the tests under tests/ are never configured. |
| 26 | HWC-00114 | pr258 | RAWRXD_BUILD_TESTS defaults OFF and build.yml does not enable it, so CI never builds the root test harnesses. |
| 27 | HWC-00246 | both | Certification executables are built but have no add_test: rawr_certify, rawr_logit_certify (HWC-00247), deep2_gpu_certify (HWC-00233), reap-cert-parity (HWC-00251), plus 40 more test-like executables. |
| 28 | HWC-00028 | both | scripts/gui_acceptance.ps1 reports NOT_IMPLEMENTED for the GUI checks: gutter rendering, scroll/resize, launch artifact, PDB break/step, ANSI VT (HWC-00024..00031). Native IDE GUI acceptance is incomplete. |
| 29 | HWC-00479 | both | Test targets never built by CI: rawrxd_production_tests, rawrxd_computer_use_tests (HWC-00394), rawrxd_computer_use_ide_verify (HWC-00393), flight_recorder_smoke (HWC-00792), deep2_snap_test (HWC-00793), and 7 more. |
| 30 | HWC-00124 | all | continue-on-error: true in quality.yml:75 and performance.yml:306 (HWC-00123) makes quality and performance gates non-blocking. |


The ranking is manual. It weighs link breaks first, then features that compile but are silently off in the IDE, then IDE runtime correctness (swallowed errors, constant getters), then test and CI coverage gaps. Each item was checked against the CMake File API codemodel and, for functions, against callers and git history.


## Known context (not new findings)

- **hexmag_client "not implemented"** is BLOCKED. Recovery: `345ba71a8:src/agent/hexmag_client.cpp`, which another stream is restoring. Note: `src/agent/hexmag_client.hpp` does not exist in pr258 or pr259; the only copy is the snapshot `~dev/rawrxd/src/core/agent/hexmag_client.hpp` (HWC-00884).
- **The QuickJS extension JS bridge** (`src/modules/quickjs_extension_host.cpp`, HWC-00868..00881) is BLOCKED. It fails closed by design until a recovered JS engine is available.
- **RGIE / genesis_core / RAMF** have 0 tracked files in all three trees (HWC-M0003, BLOCKED). That work has not been pushed to these branches, so this census cannot cover it.


## Excluded (vendored / third-party / caches / archives)

These are excluded from findings but listed here so the exclusion is visible. Counts are files per tree.

| directory | pr258 | pr259 | main |
|---|---|---|---|

| `vendored:wp01_diagnostic_llama` | 4044 | 4044 | 0 |
| `vendored:3rdparty` | 2066 | 2066 | 1579 |
| `vendored:Cursor_Source_Extracted` | 837 | 837 | 0 |
| `vendored:external` | 809 | 809 | 0 |
| `cache:RawrXD_v3.0.11.0.exe.WebView2` | 508 | 508 | 503 |
| `cache:RawrXD.exe.WebView2` | 503 | 503 | 498 |
| `vendored:_deps` | 490 | 490 | 0 |
| `vendored:.archive/Full_Source/Cursor_Source_Extracted` | 466 | 466 | 0 |
| `vendored:Full Source/build_qt_free/_deps` | 459 | 459 | 0 |
| `vendored:Full_Source/build_qt_free/_deps` | 459 | 459 | 0 |
| `cache:RawrXD_v3.0.9.0.exe.WebView2` | 240 | 240 | 240 |
| `vendored:src/ggml-cuda` | 221 | 221 | 221 |
| `cache:tmp_wv2_probe.exe.WebView2` | 171 | 171 | 0 |
| `vendored:src/ggml-vulkan` | 153 | 153 | 153 |
| `vendored:RawrXD-ModelLoader/services/copilot-proxy/node_modules` | 145 | 145 | 145 |
| `vendored:RawrXD-ModelLoader/services/copilot-auth/node_modules` | 141 | 141 | 141 |
| `vendored:src/ggml-opencl` | 74 | 74 | 74 |
| `vendored:src/ggml-sycl` | 66 | 66 | 66 |
| `vendored:src/ggml-cpu` | 53 | 53 | 53 |
| `vendored:Full Source/3rdparty` | 27 | 27 | 0 |
| `vendored:src/ggml-hexagon` | 27 | 27 | 27 |
| `vendored:src/ggml-webgpu` | 21 | 21 | 21 |
| `cache:Full_Source/RawrXD_v3.0.11.0.exe.WebView2` | 16 | 16 | 0 |
| `cache:Full_Source/RawrXD.exe.WebView2` | 16 | 16 | 0 |
| `cache:Full_Source/dist/RawrXD_Enterprise_v3.0/extras/powershield/RawrXD.exe.WebView2` | 16 | 16 | 0 |
| `cache:Full_Source/dist/RawrXD_Enterprise_v3.0/extras/powershield/RawrXD_v3.0.11.0.exe.WebView2` | 16 | 16 | 0 |
| `vendored:src/ggml-metal` | 13 | 13 | 13 |
| `cache:Full_Source/dist/RawrXD_Enterprise_v3.0/extras/powershield/RawrXD_v3.0.9.0.exe.WebView2` | 13 | 13 | 0 |
| `vendored:src/ggml-zdnn` | 8 | 8 | 8 |
| `vendored:third_party` | 7 | 7 | 0 |
| `vendored:src/ggml-cann` | 7 | 7 | 7 |
| `vendored:examples/python/ggml` | 5 | 5 | 5 |
| `cache:dist/RawrXD_Enterprise_v3.0/extras/powershield/RawrXD_v3.0.11.0.exe.WebView2` | 4 | 4 | 0 |
| `cache:dist/RawrXD_Enterprise_v3.0/extras/powershield/RawrXD.exe.WebView2` | 4 | 4 | 0 |
| `vendored:Full Source/examples/python/ggml` | 3 | 3 | 0 |
| `cache:dist/RawrXD_Enterprise_v3.0/extras/powershield/RawrXD_v3.0.9.0.exe.WebView2` | 3 | 3 | 0 |
| `vendored:src/ggml-musa` | 3 | 3 | 3 |
| `vendored:Extracted_Chat_Agent_Features/agent_features/cursor-agent/dist/claude-agent-sdk/vendor` | 2 | 2 | 0 |
| `vendored:src/ggml-rpc` | 2 | 2 | 2 |
| `vendored:src/ggml-blas` | 2 | 2 | 2 |
| `vendored:(single vendored files) gguf.h` | 2 | 2 | 2 |
| `vendored:(single vendored files) llama.cpp` | 2 | 2 | 0 |
| `vendored:Extracted_Chat_Agent_Features/extension_system/all_extensions/cursor-agent/dist/claude-agent-sdk/vendor` | 2 | 2 | 0 |
| `vendored:Full Source/src/ggml-cpu` | 1 | 1 | 0 |
| `vendored:src/ggml-hip` | 1 | 1 | 1 |
| `vendored:(single vendored files) sqlite3.c` | 1 | 1 | 1 |
| `vendored:(single vendored files) stb_image.h` | 1 | 1 | 1 |
| `vendored:(single vendored files) gguf.cpp` | 1 | 1 | 1 |
| `vendored:Full_Source/src/backup_include/include/nlohmann` | 1 | 1 | 0 |
| `vendored:Full Source/src/ggml-vulkan` | 1 | 1 | 0 |
| `vendored:(single vendored files) stb_image_write.h` | 1 | 1 | 1 |
| `vendored:Full Source/src/ggml-cuda` | 1 | 1 | 0 |
| `vendored:Full Source/src/ggml` | 1 | 1 | 0 |
| `vendored:Full Source/src/ggml-blas` | 1 | 1 | 0 |
| `vendored:(single vendored files) ggml.c` | 1 | 1 | 1 |
| `vendored:include/nlohmann` | 1 | 1 | 1 |
| `vendored:Full Source/src/ggml_masm` | 1 | 1 | 0 |
| `cache:Full_Source/RawrXD_v3.0.9.0.exe.WebView2` | 1 | 1 | 0 |
| `vendored:Full_Source/include/nlohmann` | 1 | 1 | 0 |


The exclusion rule covers path segments ggml*, llama.cpp*, Cursor_Source_Extracted, node_modules, .backups, .ultra_archived, 3rdparty/third_party/external/_deps/vendor, and *.WebView2 runtime caches. Single vendored files are also excluded: json.hpp, sqlite3.c, stb_*, ggml.c/h, gguf.*, llama.h/cpp.


## Method

1. **Scan.** Every tracked text file outside the exclusions was regex-scanned per tree for the 10 categories. Comment and string context and preprocessor or CMake conditional depth were recorded for each hit.
2. **compiled_by.** Each tree was configured with CMake File API queries (codemodel-v2 and cmakeFiles-v1) under four configurations:
   - Windows with the CI defaults (ENABLE_VULKAN=ON, RAWRXD_REQUIRE_PRODUCT_DEPS=ON)
   - Windows with RAWRXD_BUILD_TESTS=ON
   - Linux/gcc with tests ON
   - the CI sub-projects tests/closure_wave/*, tests/extension_policy, tests/agentic_resilience, tools/rawrxd_parity_final and tests/reap_weight_eight (this last one failed to configure on pr259)

   The Windows configure ran on Linux through a cross toolchain (clang-cl with x86_64-pc-windows-msvc, lld-link, llvm-rc, and a shim for ml64). MASM `.asm` inputs were mapped to targets by parsing build.ninja custom commands. Headers were attributed through quoted-include closure over each target's include dirs. Sources referenced by workflows count as compiled.
3. **IDE closure.** This is the transitive link dependencies of RawrXD-Win32IDE-Native. "Built by CI" means the ALL targets under the CI default options, plus explicit `--target` names from .github/workflows, plus their transitive dependencies.
4. **Function checks.** For stub-like functions (categories 02 and 06) and uncompiled sources (category 08), I built a live-definition index and a call-token index from compiled TUs:
   - An uncompiled file is NEEDS-WORK only when it defines a symbol that is declared in a live header, called from compiled code, and defined nowhere live. Otherwise it is OBSOLETE, or IMPLEMENTED-ELSEWHERE with a path.
   - Historical bodies were found by scanning 13,599 unique historical C/C++/asm blobs, then running `git log --all --find-object`. These appear as `recovery_candidate` values of the form commit:path or blob:path.
5. **Disposition rules.**
   - LEGITIMATE-BY-DESIGN: COM `E_NOTIMPL`/`S_OK` interface methods, fail-closed diagnostics, scanner/marker text, deliberate commented catches, and opt-in dev options (sanitizers, coverage, packaging, ...).
   - OBSOLETE: code in no configured target, or in snapshot trees (`~dev/`, `RawrXD-ModelLoader/`, `.archive`, ...).
   - IMPLEMENTED-ELSEWHERE: `#if 0 DUP_*` blocks whose active definition exists.
   - BLOCKED: known blocked streams and platform-isolated tests.

## Limitations

- The Windows configure is a cross configure from Linux, not MSVC. Generator expressions or `if(MSVC)` branches that depend on the real compiler could differ. Nothing was compiled or linked. Link gaps (for example HWC-M0002) come from symbol analysis, not from a linker run.
- Dispositions outside the top 30 are rule-based and heuristic, about 9k records. OBSOLETE means unreferenced by any configured target. Nothing was removed.
- Name-collision false positives were excluded by hand from the top 30: K2LivePolicy_Hysteresis (already defined in K2LivePolicy.cpp), ollama_blob_parser.cpp (a duplicate of the compiled `_impl`), ghost_text_renderer, qtapp/gpu_backend, kartgib, and `~dev` collisions.
- The IDE CI workflows were not re-run for this census.
