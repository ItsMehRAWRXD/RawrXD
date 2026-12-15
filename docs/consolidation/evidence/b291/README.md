# B291 evidence: RawrXD-Win32IDE-Native target-level declared-vs-defined audit

Tree: `rawrxd/consolidation` @ 35f08991fd (B291-M10).

Method (analysis only, nothing here is a Windows build):
- every Native source (`units_native.txt`, 197) and every source of the libraries it
  links (`units_libs.txt`, 194: deep2_engine_lib incl. 7 FutureConsumer_* +
  ReapMoETransformer, rawrxd_gpu_compute, rawrxd_compression_core,
  agentic_backend, config, test_explorer, coverage, computer_use, sast, secrets,
  dependency_audit, browser, security, production) compiled with
  x86_64-w64-mingw32-g++-posix 13, `-std=c++20`, using the Native target's own
  `target_compile_definitions` (`_MBCS`, WIN32_LEAN_AND_MEAN, HAVE_DEEP2_ENGINE=1,
  HAVE_GGML=1, RAWRXD_HAS_AGENT_SESSION=1, RAWRXD_HAS_COMPUTER_USE=1, ...); see
  `method/natobj2.sh`. 94 UTF-16 sources converted to UTF-8 in a mirror;
  `method/mgw_shim.h` emulates `__try/__except`, `_ReturnAddress` (analysis only).
  `compile_results.txt`: 389/391 on the first pass; Win32IDE_Deep2Bridge.cpp fixed by
  B291-M10, compression_core.cpp compiled without RAWRXD_HAVE_ZLIB (no zlib.h here).
- ggml.c / ggml-quants.c / ggml-alloc.c / ggml-backend.cpp / ggml-threading.cpp added.
- full link `method/natlink.sh`: **0 multiple definitions**, 101 unresolved, all
  environment classes (`native_link_undefined_summary.txt`): 65 Vulkan loader, 32 MASM
  procs owned by `_DEEP2_MASM_OBJECTS` (`masm_symbols_owner.tsv`), 2 ggml-vulkan,
  `_dupenv_s` (mingw msvcrt), `_exception_code` (SEH shim). 0 project C++ symbols.
- `target_decl_audit_native.tsv`: every prototype in the 479 headers the target
  includes. 6002 defined in source, 79 defined in MASM macros, 47 ctags
  static_assert artefacts, **335 DECLARED_NOT_DEFINED** (no body anywhere in the tree,
  and — since the link has no unresolved project symbol — not called by the target).
- Win32IDE.h has 71 of those: 30 have bodies in history snapshot commits
  (`win32ide_history_recovery_plan.tsv`, mostly 1e80dccb12 = preserved worktree
  f68bebfa); recovering them verbatim was attempted and 9 do not compile against the
  canonical Win32IDE class (`win32ide_recovery_compile_rejects.txt`: missing members
  themeId/windowAlpha/IDM_THEME_*, slash-overlay API, g_sidebarStringHeap,
  signature mismatches). 41 were never implemented on any ref
  (`win32ide_never_implemented.txt`). Not applied: IDE completion is owned by the
  owner's PC job (instruction 2026-12-07 19:25 EST).
- `dda_residency.tsv`: residency headers; ResidencyManager 38/38 declared names defined.
