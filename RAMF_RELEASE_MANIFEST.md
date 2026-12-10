# Genesis Execution v1 - Release Manifest

**Tag**: `genesis-exec-v1`
**Date**: 2026-12-07
**Status**: Release candidate

## Overview
Zero-dependency, pure x64 MASM execution kernel implementing a verified DSL execution engine with:
- Overflow-trapped 64-bit integer arithmetic (ADD, SUB, MUL, DIV)
- Division-by-zero and INT64_MIN / -1 guards
- Assertion-gated emission (`assert_eq`, `assert_gt`)
- Request-local state (no global mutable state)
- Single-lifespan execution (all state dissolved on return)

## Artifact Inventory

| File | Size (bytes) | SHA256 | Description |
|------|-------------|--------|-------------|
| ramf_proto.dll | 8192 | 54D4893800E36EFFA56BCE38705DEA286E1E6A8BFE70CCF490B629FA9B8E69DF | Compiled DLL, 19 exports |
| ramf_test.exe | 144384 | 207E537B492EA0E80BB115AA0478C1395CA343DCBEAEDB16E2F1A4AE9276EF03 | RAMF diagnostic test harness |
| test_exec_graph.exe | 143360 | 3DC636349AB896561EC94C45909A6AAF9E518E4E3F2650A1BA565F8731F4D2C9 | Genesis execution verification harness |
| ramf_proto.asm | 15277 | D54A91519CDD592DA1E73C07944E849D32AB3383F8BFA5C8682BB3A5982D7238 | MASM source: RAMF prototype DLL |
| genesis_core.asm | 20172 | 4FCA0CEFC0D11D2473525622F7EEDBE880B1C2594209D51824801CD40C1EA462 | Genesis core: dictionary, edges, AIM targeting |
| genesis_exec_graph.asm | 14578 | 8F7F0E867927C77DD662A53ACF813A55018A9ACDAB3E57B55EDEBE421F0E914F | Genesis exec graph: DSL compiler + verifier |
| build_ramf.ps1 | 4965 | BC43609B00C0095874F777E6A9B1E7AFFDBC4204D6642051AA6455966521F625 | PowerShell build script |
| ramf_test.c | 5006 | 967DB8D5DFEE4A8B2DC70EFBA4DB765734CBDE4586CB164925A859C896495B2C | RAMF diagnostic C harness |
| test_exec_graph.c | 4305 | 96B43F439941F184F6E4CB15D4E1B441BEE1754DB20F7DC313E06B8893285B8E | Genesis exec graph C harness |
| RAMF_FORMAT.md | 5048 | 5EA73D7ECDFE76779DDBCE9B79218098FC47FF5F36D58DECA4202395AB7075FF | RAMF format specification |

## Exported Symbols (19)

| Ordinal | Name | Source Module |
|---------|------|--------------|
| 1 | DllMain | ramf_proto.asm |
| 2 | GenesisAcquireRawBuffer | genesis_core.asm |
| 3 | GenesisAim | genesis_core.asm |
| 4 | GenesisCompileAndRun | genesis_exec_graph.asm |
| 5 | GenesisDictIntern | genesis_core.asm |
| 6 | GenesisDictLookup | genesis_core.asm |
| 7 | GenesisEdgeAdd | genesis_core.asm |
| 8 | GenesisInit | genesis_core.asm |
| 9 | GenesisObserve | genesis_core.asm |
| 10 | GenesisSize | genesis_core.asm |
| 11 | GenesisStep | genesis_core.asm |
| 12 | GenesisTraverseNeighbors | genesis_core.asm |
| 13 | ramf_forward | ramf_proto.asm |
| 14 | ramf_free | ramf_proto.asm |
| 15 | ramf_get_api | ramf_proto.asm |
| 16 | ramf_init | ramf_proto.asm |
| 17 | ramf_query | ramf_proto.asm |
| 18 | ramf_token | ramf_proto.asm |
| 19 | ramf_verify | ramf_proto.asm |

## Test Results

### ramf_test.exe (RAMF diagnostic harness)
All 7 RAMF exports verified:
- ramf_init → 0 ✅
- ramf_verify → 0 ✅
- ramf_forward → 0, out_token=0, logits=[0.5100 0.1100 0.0100 0.0100] ✅
- ramf_token → 0, sampled=0 ✅
- ramf_query → 32 bytes ✅
- ramf_free → success ✅

### test_exec_graph.exe (Genesis execution verifier) - 8/8 passed

| # | Test Case | Input DSL | Expected Output | Result |
|---|-----------|-----------|-----------------|--------|
| 1 | empty prompt | `` | `` (ret=0) | PASS |
| 2 | single set+emit | `set r0 42; emit r0` | `42` | PASS |
| 3 | basic mul + assert_eq | `set r0 21; set r1 2; mul r0 r1; set r2 42; assert_eq r0 r2; emit r0` | `42` | PASS |
| 4 | basic sub | `set r0 10; set r1 8; sub r0 r1; emit r0` | `2` | PASS |
| 5 | basic div | `set r0 42; set r1 3; div r0 r1; emit r0` | `14` | PASS |
| 6 | div by zero fails closed | `set r0 10; set r1 0; div r0 r1; emit r0` | `` (ret=0) | PASS |
| 7 | add overflow fails closed | `set r0 9223372036854775807; set r1 1; add r0 r1; emit r0` | `` (ret=0) | PASS |
| 8 | assert_gt fails closed | `set r0 5; set r1 10; assert_gt r0 r1; emit r0` | `` (ret=0) | PASS |
| 9 | assert_eq fails closed | `set r0 10; set r1 20; emit r0; assert_eq r0 r1` | `` (ret=0) | PASS |
| 10 | no emit fails closed | `set r0 42; assert_eq r0 r0` | `` (ret=0) | PASS |
| 11 | unknown opcode fails closed | `set r0 42; bogus r0 1; emit r0` | `` (ret=0) | PASS |
| 12 | negative integer | `set r0 -7; emit r0` | `-7` | PASS |

## Build Commands

```
ml64.exe /nologo /c /Fo ramf_proto.obj ramf_proto.asm
ml64.exe /nologo /c /Fo genesis_core.obj genesis_core.asm
ml64.exe /nologo /c /Fo genesis_exec_graph.obj genesis_exec_graph.asm
link.exe /nologo /DLL /ENTRY:DllMain /NODEFAULTLIB /LARGEADDRESSAWARE:NO /OPT:REF /OPT:ICF /OUT:ramf_proto.dll /EXPORT:DllMain /EXPORT:ramf_init /EXPORT:ramf_forward /EXPORT:ramf_token /EXPORT:ramf_query /EXPORT:ramf_verify /EXPORT:ramf_get_api /EXPORT:ramf_free /EXPORT:GenesisSize /EXPORT:GenesisInit /EXPORT:GenesisDictLookup /EXPORT:GenesisDictIntern /EXPORT:GenesisEdgeAdd /EXPORT:GenesisObserve /EXPORT:GenesisAcquireRawBuffer /EXPORT:GenesisAim /EXPORT:GenesisStep /EXPORT:GenesisTraverseNeighbors ramf_proto.obj genesis_core.obj genesis_exec_graph.obj kernel32.lib
```

## Build Verification

```
dumpbin /symbols genesis_exec_graph.obj | Select-String UNDEF
# Expected: zero matches (no undefined external symbols)
```

## Compliance Claims

- **Zero dependencies**: No C runtime, no external ML frameworks, no pretrained weights
- **Zero hardcoded answers**: All outputs computed at runtime from input DSL
- **Zero global mutable state**: All state is caller-owned
- **Windows x64 ABI compliant**: RBP preserved, nonvolatile registers saved/restored, 16-byte stack alignment
- **Pure x64 MASM**: Assembles with ml64.exe (Microsoft Macro Assembler)

## Known Limitations

- DSL is limited to 8 opcodes (set, add, sub, mul, div, assert_eq, assert_gt, emit)
- Maximum 64 graph nodes per compilation
- Maximum 16 registers
- Natural language → DSL compilation not yet implemented (see genesis_curriculum.asm)

## GitHub Publication

Status: Pending (write access pending)
Proposed tag: `genesis-exec-v1`
