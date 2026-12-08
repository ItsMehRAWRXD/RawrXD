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

## Run 2 — after Oh G's 02:46 ET decisions (ESP direct edges; curriculum import + repair)

Source tip under test: `2f5a16bf71b027fc855358680160aef3fc2e17a5` (sources byte-identical to the PC staging files below).
Free RAM before each step 31.9-32.9 GB of 63.1 GB. One step at a time. No /FORCE. `run_all_gates.ps1` not run. GPU suspended: Houdini streaming held.

| file | SHA-256 |
|---|---|
| rgie_core.asm | A812B906864BD0870D056552654AA51F6BEEEDEAD5DC39E3BEEE3F5BBABE5208 |
| rgie_genesis_regress.c | BE028B3E886622E26DDBD04DA0975A091D261F10AF3A743A5348E22D718FA6F6 |
| build_and_run.ps1 | 5CEF983A16F900CA35F511F279ADE2C4E93FCF046E0C4B8AD6624BEB53B9B88B |
| phase2/genesis_curriculum.asm | EA1823B51199CCF792BA06A323BD8D37BD542857B1946DF1E61893557ACA9F9F |

```
MILESTONE_ID:    P76/P90 regress (rgie_genesis_regress, 16 tests incl. P76-ESP)
COMMIT_SHA:      2f5a16bf71b027fc855358680160aef3fc2e17a5
SOURCE_FILES:    rgie_core.asm, rgie_utf8.asm, rgie_syntax.asm, rgie_abi_probe.asm, rgie_genesis_regress.c
BUILD_TARGET:    rgie_genesis_regress.exe  71F87CCE998F8F27A1EAEF0590C7451A8D4D5434FEAAC77C357F2E2A999C87C7
TEST_COMMAND:    powershell -File build_and_run.ps1 -Step regress
EXPECTED_RESULT: 16/16 passed, exit 0
ACTUAL_RESULT:   16/16 passed (same harness against 3b83c02a core: 12/16, P76-ESP saturation, P79-GENERATE, P79-BUDGET, P82-EXECUTE FAIL)
EXIT_CODE:       0
CI_RUN_URL:      none (local PC run; no CI job exists for these targets)
STATUS:          PASS (provisional, local)

MILESTONE_ID:    P90 provisional gates (rgie_p3_cert: RGIE-01..15 + SELF-01..06)
COMMIT_SHA:      2f5a16bf71b027fc855358680160aef3fc2e17a5
SOURCE_FILES:    37 RGIE modules + rgie_abi_probe.asm + rgie_p3_cert.c (rgie_engine.lib B81283925B0F6B469A08B386CEC929517E840C9ACD7F67BDE505F40A973144DA)
BUILD_TARGET:    rgie_p3_cert.exe  FA2ABD54158B005759968D8DBC27BC3DBE3E60E8F2A91B719CB355CC651AB887
TEST_COMMAND:    powershell -File build_and_run.ps1 -Step p3
EXPECTED_RESULT: 21/21, exit 0
ACTUAL_RESULT:   21/21 passed (RGIE-07: rc=5, esp before=0 after=5; test unchanged)
EXIT_CODE:       0
CI_RUN_URL:      none (local PC run)
STATUS:          PASS (provisional; separate from the 24 formal certifications)

MILESTONE_ID:    Unified rgie.exe (genesis_entry + RGIE engine + phase2 genesis_core/curriculum/exec_graph/ramf_proto)
COMMIT_SHA:      2f5a16bf71b027fc855358680160aef3fc2e17a5 (genesis_core/exec_graph/ramf_proto/genesis_entry are staging files, not in Git)
SOURCE_FILES:    genesis_entry.asm 76B55F0D..., p2\genesis_core.asm 4FCA0CEF..., p2\genesis_curriculum.asm EA1823B5..., p2\genesis_exec_graph.asm 8F7F0E86..., p2\ramf_proto.asm D54A9151...
BUILD_TARGET:    rgie.exe  52642BDCCE9988FB692B8FEC242001EC582C4184BD62E41950294A97D8E89A55 (link exit 0, no /FORCE)
TEST_COMMAND:    powershell -File build_and_run.ps1 -Step unified
EXPECTED_RESULT: all checks PASS, process exits 0
ACTUAL_RESULT:   P3-10 8/8, P3-12 4/4, P3-11a Curriculum 10/10 PASS (no ABI-VIOLATION, no hang); P3-11b GenesisSize PASS, then
                 access violation in GenesisInit (genesis_core.asm): after 'rep stosd' RCX is 0 and 'mov rdi, rcx' makes RDI = 0,
                 so 'mov [rdi + OFF_TSC_BASE], rax' writes address 0x18. genesis_core.asm is not imported/edited (outside the brief).
EXIT_CODE:       0xC0000005 (-1073741819)
CI_RUN_URL:      none (local PC run)
STATUS:          FAIL (crash in genesis_core GenesisInit; curriculum section passes)
```
