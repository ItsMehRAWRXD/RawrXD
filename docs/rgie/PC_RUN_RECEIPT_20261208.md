# RGIE P76-P90 staging run receipt (owner's PC, 2026-12-08, America/New_York)

Folder: `F:\rawrxd_rgie_stage_20261208_011011` (isolated; `F:\rawrxd\src` untouched; no model files touched).
Toolchain: ml64 14.44.35228.0, cl/link from VS 2022 Build Tools (vcvars64), no `/FORCE`. Free RAM before each step ~43.5 GB of 63.1 GB.
Everything below is a Windows/ml64 result. The Linux/UASM runs were pre-checks only.

| step | result |
|---|---|
| hash | exit 0 (all staged source hashes in the commit messages of this branch) |
| regress (`rgie_genesis_regress.exe`) | 15/15 passed, exit 0; SHA-256 `F04730707204EFDBC2707A3AB4F0FD02D3083DA98A263A4D2BB87ADEE18A2694` |
| p3 (`rgie_p3_cert.exe`, 21 provisional gates: RGIE-01..15 + SELF-01..06) | 20/21, parent exit 1; only **RGIE-07 FAIL** (see BRIDGE_ABI_PROPOSAL.md section 4); SHA-256 `F8C6051FCBD4B5688C92C4EA216F52CE886419C44F5C50AA3D4773A7889DCB66` |
| houdini | ml64 exit 0; DLL link exit 0 (no /FORCE); runtime exe exit 1 (bad=3): Init -> 0 (audit rejects real vulkan-1.dll: exports start with E9 jmp), Register OK on a real file, missing file -> -1, Stream -> 0 (module never sets g_ActiveGpuCount), Drain -> 0. **Real streaming NOT verified.** DLL `A319EA183F790AB177AEEB2EA932592F3088CFD88E00BFE705CFE4228895A394`, runtime `82151BAD09B71CE9151DDF6F8B389CCCBC67B9B8A6F5ED4ED74977D73BBF4404` |
| unified (`rgie.exe` = genesis_entry + RGIE engine + Phase 2 genesis objects) | ml64 x5 exit 0, link exit 0 (no /FORCE); run: TIMEOUT after 120 s. Output: P3-10 RGIE core 8/8 PASS, P3-12 RAMF/exec-graph 4/4 PASS, Curriculum init PASS, then `[ABI-VIOLATION] mask=0x20 in CurriculumInternWord`, `[FAIL] CurriculumConceptId('river') == interned id (-1)` with `[ABI-VIOLATION] mask=0x8 in CurriculumConceptId`, then hang. These are in the Phase 2 `genesis_curriculum.asm` (not part of this branch) and were not modified. `rgie.exe` SHA-256 `D49CE01331D69CDF8F4DD3D5A224422DA1762CF13F0CFED00F02ED6B207D3FCD` |

The 21 provisional gates are separate from the 24 formal certifications; nothing here claims the formal certifications.
