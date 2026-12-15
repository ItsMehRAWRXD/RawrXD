# B282 root CMakeLists.txt change requests (for the root CMake owner)

The root `CMakeLists.txt` is owned outside the B282 extension/CI lane. These are
write-ups only; none of them is applied in this lane except where noted.

## R1 - MASM consumers of reap_weight_eight.asm (HexMag build.ps1 / VS generator)
* Evidence: HexMag Swarm & IDE Build Test, run 47984391129 job 147201149300 (head e26ce7ec):
  `test_reap_weight_eight.obj : error LNK2001: unresolved external symbol ReapWeightScaleMin`
  (+5 more, `LNK1120: 6 unresolved externals`, target reap_weight_eight_test).
* Cause: under the Visual Studio generator the `.asm` listed as a plain source / genex
  source is not assembled. 23 consumers: reap_weight_eight_test (CMakeLists ~6649) and the 22
  genex consumers (deep2_agentic_loop, deep2_agentic_repair, deep2_argmax_fixtures,
  deep2_bench_tps, deep2_context_scaling, deep2_d1_prefill_parity, deep2_descriptor_stress,
  deep2_dualgpu_forward, deep2_exec_trace, deep2_gguf_lifecycle, deep2_gpu_certify,
  deep2_lifecycle_probe, deep2_parity_trace, deep2_prefill_parity, deep2_production_greedy,
  deep2_spec_bench, deep2_strata_bench, deep2_strata_chat, deep2_strata_chat_multiturn,
  deep2_strata_chat_session, ltt_tensor_invoke, strata_bridge_acceptance).
* Proposed (isolated object approach, already used for rawrxd_gpu_compute in 17b922aa9):
  one `add_custom_command` producing `${CMAKE_BINARY_DIR}/reap_masm/reap_weight_eight.obj`
  wrapped in a single `add_custom_target(reap_weight_eight_masm DEPENDS <obj>)`; each
  consumer gets `target_sources(<t> PRIVATE <obj>)` + `add_dependencies(<t> reap_weight_eight_masm)`
  (one producer, so no VS parallel-race), replacing its genex line. No global ASM_MASM
  setting, one ReapWeightProjection definition (the .asm), no new sources.

## R2 - ELF-only link hardening applied to MinGW (CMakeLists ~245)
`-Wl,-z,relro/now/noexecstack` and `--no-copy-dt-needed-entries` are added for `MINGW OR UNIX`;
MinGW ld rejects `-z`. Proposed: guard the block with `if(NOT WIN32)` (keep `-pie`/`-fPIE`
for MinGW only if wanted). The fuzz workflow no longer reaches MinGW (B282 pins cl), so this
is a latent defect, not a current CI blocker.

## R3 - ENABLE_VULKAN=OFF still compiles Vulkan headers
Same HexMag log: `src/deep2/vulkan_compute.h(7,10)` / `include/vulkan_compute.h(11,10):
fatal error C1083: Cannot open include file: 'vulkan/vulkan.h'` in RawrXD-CLI-V2,
deep2_agentic_loop, RawrXD-Win32IDE-Native and rawr-reap with `-DENABLE_VULKAN=OFF`.
Either those targets must be excluded/route around Deep2 Vulkan when ENABLE_VULKAN=OFF,
or the workflow must install the Vulkan SDK (as other Windows jobs do). Needs an owner
decision; not changed here.

## R4 - RawrXD-IDE (src/ide_main.cpp, src/ide_window.cpp, CMakeLists ~5454)
The header chain is restored from history (src/ide_window.h 2878de95,
src/engine/react_ide_generator.h 347a0c19; see recovered_ci_sources.tsv) and the
`<richededit.h>` typo is fixed, but the Dec-7 `ide_window.cpp` uses `qWarning` (Qt) and
WebView2 COM types (`ICoreWebView2Environment`, ...) that no historical header declares and
the target does not provide (no WebView2 SDK include). Remaining: owner decision whether
RawrXD-IDE stays in the default WIN32 build. No stub header was written.

## Root edits made in this lane (for review)
* 17b922aa9 (pushed): rawrxd_gpu_compute uses the explicit ml64 object instead of the genex.
* 1512b40a0: Native-Ext block only: `RAWR_QUICKJS_STUB=1` (EXT-001), AgentSession ownership
  comment (EXT-002), `FATAL_ERROR` when `RAWRXD_NATIVE_IDE_EXT=ON` cannot be built (EXT-003).
  Inside the `if(RAWRXD_NATIVE_IDE_EXT)` block (default OFF); revert on request.

## R5 build-windows-clang: `/VOLATILE:ISO` rejected by clang-cl (run 47997482512, a97bec4e2)
`clang-cl: error: no such file or directory: '/VOLATILE:ISO'` for every ggml-base TU.
CMakeLists.txt:185 adds `/VOLATILE:ISO` under `$<CONFIG:Release,...>` for all MSVC-like
compilers; clang-cl has no `/volatile:` switch. Proposed: emit it only when
`CMAKE_CXX_COMPILER_ID STREQUAL "MSVC"` (clang-cl reports `Clang` with
`CMAKE_CXX_COMPILER_FRONTEND_VARIANT MSVC`), e.g.
`$<$<AND:$<CXX_COMPILER_ID:MSVC>,$<CONFIG:Release,RelWithDebInfo,MinSizeRel>>:/VOLATILE:ISO>`.
Not edited here: root CMakeLists.txt is owned by the other lane.
