# RGIE recovery provenance

Recorded 2026-12-08 (America/New_York) during the P76-P90 isolated staging run.
This file records where RGIE sources were found and how they differ. **No divergent copy was added as parallel source.**

## 1. Imported baseline (commit A)

`src/asm/rgie/` is a byte-identical import of
`F:\rawrxd\src\asm\rgie\phase3_verified_20261207_185203\src\` (45 files). Every SHA-256 matches the PC listing taken
2026-12-08 01:3x ET and the box copy in `/workspace/rgie_alt/{new,src}`; each hash is listed in the commit message of commit A.
The four root-level receipt files of that folder are under `docs/rgie/phase3_verified_20261207_185203/` (same bytes).
The folder's `bin\`, `obj\`, `logs\`, `run\` (binaries and run logs) are NOT imported.

Implementation class per its own receipt (`p3_receipt.json`): **ALTERNATE (regenerated 34 modules via emit_rgie_34.ps1)**.
No tracked RGIE, genesis_core or RAMF sources exist in any of the 865 refs of the repository (path search of full history,
GitHub code search of the default branch returned 0 hits for the bridge export names) - this import is the first Git copy.

## 2. Divergent copies - recorded, NOT imported

### 2.1 PC working copy `F:\rawrxd\src\asm\rgie\` (82 top-level files read read-only)
`rgie_core.asm` SHA-256 `ED042D3F35AB80411C174A04978149150AFFA5EFBB997640303A10E3EC7EB406`, 39645 bytes, edited 2026-12-08 00:30 ET.
Relative to the phase3_verified `rgie_core.asm` (`AE14F94C8997279CFB79E40D68F963E2856C5AD5C15BEC73FC28B1CDE892D503`, 41842 bytes):
- has no `RGIE_ABI_WRAP` register-saving wrappers, no `RgieCoreImpl_*` procs and no `Genesis*` PUBLIC aliases
  (the bridge modules `rgie_graph/math/planner/generate/search/verify/inference` import `Genesis*`, so they would not link);
- `gIntern` rewritten to take the state pointer from RCX, but `Learn` calls it without setting RCX -> NULL deref
  (a UASM/Linux behavioral pre-check of that file crashed P78/P79/P81/P82 with SIGSEGV at 0x19; not an ml64 result);
  it returns `0xFFFFFFFF` without setting `GS_LAST_ERR`, and writes a NUL at slot+len+1 (overruns into the next slot / `GS_WCOUNT` for len 31);
- adds Ping/SetTscPerMs return values 1/0 + null checks (owner decision 2026-12-08: NOT adopted, current returns kept);
- still contains the original defects fixed in this branch (gIsDelim ZF, 224-entry gDelimTab, gEspScore index, Execute/Plan bugs).
Same-directory modules: 34 of the 37 files that differ from phase3_verified differ only in whitespace / trailing blank lines
(`diff -B -w` empty); `rgie_syntax.asm` adds an empty-input early `mov eax,1 / ret` inside the old structure;
`rgie_utf8.asm` adds partial overlong checks. 10 files exist only in the working copy (abi_trampoline, beacon_bridge,
gpu_dual_cert, hid_zero_storage_seed, instruction_synth, layer_slice_slicer, model_quant, monitor_driven_scheduler,
universal_deep2_host, vulkan_streamer) plus build/fix scripts.

Per-file table (SHA-256 / mtime / relation to phase3_verified):

| file | SHA-256 | mtime (ET) | relation |
|---|---|---|---|
| build_and_run_cert.bat | 0B26BBAD6DDDCDF5886D8CA31B52AFB22B254AB75FBED3F54D2551D07401B846 | 2026-12-07 17:29 | not in phase3_verified |
| build_core.asm.bat | DA36DEDC9C4F3E07961B62F9C76DA6BF69EAF6F4DC511DAB3150199644558E92 | 2026-12-07 17:52 | not in phase3_verified |
| build_core2.bat | E0E688212542402D539E543C9870F2ACEDF00AD2A3AB4B2886A516E766DD2B5A | 2026-12-07 18:24 | not in phase3_verified |
| build_core_only.bat | 37D8BEB52A4B40C1F97B27667E26180573041BDC270AA5D9E5D87871B3C829DB | 2026-12-07 17:24 | not in phase3_verified |
| build_full_cert.bat | 03C15F505E48963D41D64E2AB7B5438FE67F720EDC4E9C54C34979DE2EC9FD36 | 2026-12-07 18:08 | not in phase3_verified |
| build_full_cert_debug.bat | D66E08EC66C137421066AA8A04B24264F41CE8D34902C26D705A2D967CB6AA49 | 2026-12-07 18:24 | not in phase3_verified |
| build_lib.bat | A0A75E5A9A4841DC4C9F71035317C7C1071C2249C61099851EE14B8D9DA4C369 | 2026-12-07 17:26 | not in phase3_verified |
| build_rgie.cmd | 6FEFFF4DF36D0BF53C479296CE764E8D16A15BA4D2C379A51C613D9B471492BB | 2026-12-07 16:43 | not in phase3_verified |
| check_undef.bat | 9BF4DC0BC05712D5BB90E0319C8EDBA8A684549750935334CAD14D8B313A90A5 | 2026-12-07 15:57 | not in phase3_verified |
| emit_rgie_34.ps1 | 6A4349758FA114F44A6A0CBB3238F4BF3A163767C6D095BA7EBE6ED0CF98B817 | 2026-12-07 18:03 | not in phase3_verified |
| fast_link_core.ps1 | B7000C5E860919C2ECDC11E2000ED88A07B6113144E55636B9B3CE3EA2FC882C | 2026-12-07 17:17 | not in phase3_verified |
| fix_corrupted_files.ps1 | F9E9A8A503ABF0A6755D444566E2265E09136CF91D674DD8B36215A68E86D3E6 | 2026-12-07 15:27 | not in phase3_verified |
| fix_files_v2.ps1 | F0E1E681D0AF5AE6DC8DFAA5D108836C6BE4ED4E2959ED1E79750B97B3E6A272 | 2026-12-07 15:28 | not in phase3_verified |
| fix_rgie_syntax.ps1 | 8316ACD66FF470115641AE3A5F89DB48910B93DC68099A26031E66243369BEB5 | 2026-12-07 15:17 | not in phase3_verified |
| fix_rgie_syntax_v2.ps1 | A759DEDBD12C6ADF58D35C5964C7428BB7FC3499FA068A3E7E71D1D5BCBA2289 | 2026-12-07 15:19 | not in phase3_verified |
| fix_rgie_syntax_v3.ps1 | 8301DBB47B3807ACE97509B3DFEBB6347098BA9DFB86F6601267629A41FB35C9 | 2026-12-07 15:21 | not in phase3_verified |
| fix_rgie_syntax_v4.ps1 | 4A67AB375D99B645F5C63A6956127EDDF80199FDFE02E6662FC42D7D9185971F | 2026-12-07 15:23 | not in phase3_verified |
| genesis_entry.asm | 76B55F0DF334AC51EC4EC51BC87BED3B2C7647E076425AB322B0EBF9000E5090 | 2026-12-07 18:55 | identical |
| output.txt | E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855 | 2026-12-07 18:23 | not in phase3_verified |
| phase3_closure.ps1 | 2777D981E1F43C1A2CA018DDEEB6356191BD8DE9B78FC0782A22D309FEC30771 | 2026-12-07 17:55 | not in phase3_verified |
| recover_rgie_baseline.ps1 | CF5A018CAC91D9B59AC335A59F24C2D469D813ED784BDE346F8CB064515B110D | 2026-12-07 16:04 | not in phase3_verified |
| rgie.inc | A14C1CFBAD80CC2F16E6CF6874AB29BC6EA1941D26DE6602D7BE7DF780ADE20D | 2026-12-07 17:13 | identical |
| rgie_abduction.asm | 48B41A9D448E700626A0BDCD7ABE337E608FDFC499C59F9088056FAEE7E9AC59 | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_abi.asm | A95CC60FCB75C8310DAC09E24A2A855D248435D9C0E8B3A07BF893BC678AA75B | 2026-12-07 23:49 | differs from phase3_verified |
| rgie_abi_probe.asm | F43BF0EB3B86E4343C5C21A5828A40DA01509CC59974318CA86A246DA2C72FE9 | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_abi_trampoline.asm | 1B8682EFA00DFD9F9BBA70F6C314EE9B08FCBEEFF03559B8CAE26F3B093A0FA7 | 2026-12-08 00:04 | not in phase3_verified |
| rgie_association.asm | 8271EE54E8CF11CC74FB0128F71686B4715E336FC927D1CBA21E601607A73FED | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_beacon_bridge.asm | 463B63D2206E36A68374DCD3F450AC88A8BCF6BE0AC808F67E3AC6BFF551AE7A | 2026-12-07 23:56 | not in phase3_verified |
| rgie_candidates.asm | 438011A662E73D2A4083B72AA31AB991B6A625425EC1E4F02D5B72C05F299EA0 | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_cert_harness.cpp | 82611B2A816E9387CF2B7816831E30BC9E1EBB9437DD2CB405DC81BF1884F359 | 2026-12-07 18:48 | identical |
| rgie_confidence.asm | 885774A1FC0BC6608F46015538AD0300C5FDA38961243B0019603E958004C0D8 | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_constraints.asm | 5324C6634A210B9BC0811E3B8D995DC24C61A8AE900723ECDFFFD69BE6FE49AB | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_context.asm | 8C93859D4CA18CA7C826145A89E4568463A1F412D1682AEADBBA0135D2F02005 | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_contradiction.asm | CCEC9ED9719AC1E6C791FF66B116C508D28A331D6B3FEED674BC700016D6F9CC | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_core.asm | ED042D3F35AB80411C174A04978149150AFFA5EFBB997640303A10E3EC7EB406 | 2026-12-08 00:30 | differs from phase3_verified |
| rgie_correct.asm | 3C2C877EBA2CD337DA401469B9AE4093EF20B3CA7BCA3DAD6A7C1BC7DB4638B8 | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_deduction.asm | BB5EC9FBA38B35DF001B746DBC8538102066C4485AF736CCC06FFDB8693E0D30 | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_demo.asm | C03C722D318E5FDFE25DAC844E93206A64F1577CADEFE475E6AC6FF3211D575C | 2026-12-07 18:44 | identical |
| rgie_entities.asm | F10161140D9471B591C89313B936769A34041F078C5268AEAD73984372ED82E7 | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_evidence.asm | 57132E08842C20B24F0D644EB579AE87D48BE18E3D7C5A33087F4BA1EB91D30C | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_full_cert.cpp | 2BA5E0B38F27E0C4788206B13028C197B3EC69DA9769A4AAA1A2D961A2AED7BD | 2026-12-07 23:53 | differs from phase3_verified |
| rgie_generate.asm | B73D9A80B0D87249C10B4DDFECB8393BCFCAD35D89DB4C4BD896A21F2E3E6FA1 | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_gpu_dual_cert.asm | 273BB485C9D8F2A91D3DC3D2A4795DF62FAFBC4F88D41C96BBC7B5BFA86E1A7A | 2026-12-07 23:53 | not in phase3_verified |
| rgie_grammar.asm | CE618016A569C1CC88A2068A04B7FD8974F0890584FC8E6130077D0A0A8A30B0 | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_graph.asm | 8B3C34F1E9632F00B0355C6E1F7D37D26B170123B3EC191A12A9C809C88B40E0 | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_hid_zero_storage_seed.asm | E4F4BAA218865935A96E07FA445A34C9E3B9E2C27BBCFAD86E91763112CAF201 | 2026-12-08 00:15 | not in phase3_verified |
| rgie_houdini_streamer.asm | 266AF1529F1B997AFFEE0FDEEE729780BC85E81769752CFD85557B57DDE72F03 | 2026-12-07 18:21 | identical |
| rgie_induction.asm | 39C5E6544C24DD26EED4D0075F481C387150B0E1DB8BCCB968E9CB72425D2353 | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_inference.asm | 7BE217F1B5A5D3BD4EB0EC6B21DFF05B72864BFC8A553BF724982AA5A1EEDE09 | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_instruction_synth.asm | 69DDF3242617579F29D71C6E579D1F52E11753573E09A4061E99BE7AEB6D7062 | 2026-12-08 00:03 | not in phase3_verified |
| rgie_intent.asm | 5E56E6C351C291796B0F7F099DB8D0F31EAB6098EE3058AC0B5B9734ABD96F45 | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_layer_slice_slicer.asm | F8FEEEB38F6B7B49743362E45178D4DD7C9D74BA752E2E5E1853E41B049028BA | 2026-12-08 00:00 | not in phase3_verified |
| rgie_logic.asm | 9BCC1A8F809E09919936742B6ECEE5E399A5AD3D5DE568800079A1CFEE148325 | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_math.asm | 391926433724AB85D503B01B18094A720E78AF044764A7B821AE102203953DBE | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_model_quant.asm | 52A6F132C91E850CF7E00864F62129F1F811FBF79AB4A719A6880957177D65FD | 2026-12-07 23:57 | not in phase3_verified |
| rgie_monitor_driven_scheduler.asm | 572A917FAF4719985C2E9CB74F5FD64311FAF398C02C9E8758FA99A7DE2D2F31 | 2026-12-08 00:02 | not in phase3_verified |
| rgie_morphology.asm | C983EFA062F88244EB1BFCFE4480CD8B625B81614869243EDB0F747F4555CA25 | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_p3_cert.c | 87834DFF89412CFF3D2C061914688EDA65DC0153EC614505804327A0B3FFDD2C | 2026-12-07 18:51 | identical |
| rgie_planner.asm | 87A5F83172E75F9EE8927901AE21B5F1EA841E6A2DD568C21B352C2C04CD4686 | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_probability.asm | F4588DC2F5A811161D506F0DCA3167BF0C4BC802EA409D240CCBC5FEC779F926 | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_rank.asm | 8DE3F11C86A3E1D85F173AD31771E4DBA46D41D51A41FD03600C1D147F47BE22 | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_relations.asm | F2A10375D5E3221DDB369EF3C92037EDA9C55849AA8800107CEA8FDD8C8E880C | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_retrieval.asm | 2A78DCE265774616C8EADBE2B718C41482EBD5961E14E75F0FECB9E909461508 | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_scanout_hardware_specs.asm | 5E9E82E3E03900CBC29F7114352B08E570C973A6E3F24392A861CD748D06B2FE | 2026-12-07 18:22 | identical |
| rgie_search.asm | 2249F3AF0A7B71C7AE3B90D225D753CF9784B2C56CAC82A5F6FC880DE08A0FC3 | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_semantics.asm | FACCDF1E928D28B00663A2778D08E83AEA8393F4851015F24D810EB6AA2C3BB7 | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_stream.asm | 31FB7861BD2CACCD8E3FEAE0F2DBA73D511F9C240372D4D5274F34D62F3B8425 | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_syntax.asm | 98595A7B8AFBD071730C4EAD89EEDAEE997DD207187634557CA8498891840FDF | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_tokenizer.asm | 4BE7E8CF642CD2AA704ADA75D750D5D3C8D2287B24F6C02A8F4C9582FE8FD84B | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_universal_deep2_host.asm | DA32E5B2139D79DF610B2AC7D08404DA5B7B3B30D227C2B128BBAB2275E11BFC | 2026-12-07 23:54 | not in phase3_verified |
| rgie_utf8.asm | B2B41953B995C212DDFF8BAF8CE78431687E8A3DA0271CAD88089AC8D83E163D | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_vector.asm | ED448EA60A9A2E670E8102850955E784D44B246D227D6108068210C9DB57C2A1 | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_verify.asm | 491B988B674149CB7B8181334933D99457591A415B5737A5648B701DCD0194AB | 2026-12-08 00:17 | differs from phase3_verified |
| rgie_vulkan_streamer.asm | FBC0D4B80AB19819EC8DF95A501EA6A27F7148A978401E2FF68CFE902BA26B2B | 2026-12-07 23:58 | not in phase3_verified |
| run_phase3_closure.cmd | E0809E7359D967D70416D0BFF8BC5828A7C0279E4EAEB3A363C0B7F8F97212C3 | 2026-12-07 17:06 | not in phase3_verified |
| stderr.txt | E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855 | 2026-12-07 18:23 | not in phase3_verified |
| stdout.txt | E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855 | 2026-12-07 18:23 | not in phase3_verified |
| test_core.bat | D99220117A1A947A39977B1642AEB42BDC4E4D4B5E1FC5574274F802E1BA38EF | 2026-12-07 16:13 | not in phase3_verified |
| test_direct.bat | 69CC789C81AA9EF5CD3A4256E3035EEED9A5F553F00C9D474664C7EE8C642241 | 2026-12-07 16:10 | not in phase3_verified |
| test_phase3_cert.cpp | A52A5108657EB5489048E65A77CD0D05C53CE7E277446488FE5D7C40C7E1F019 | 2026-12-07 17:04 | identical |
| test_single.bat | 085E350D9F7C13C6EA35080987B447F706DCB2655D547F065CFF85C67D78122D | 2026-12-07 16:09 | not in phase3_verified |
| test_utf8.bat | 23C01E0E4649187B113C4A5B55B68D485567962125049011BE643D98D96F0CD0 | 2026-12-07 16:59 | not in phase3_verified |

### 2.2 Box `/workspace/rgie_alt` (agent scratch from the earlier verification run)
- `new/` : the 8 files changed by that run (phase3_verified copies; `new/rgie_core.asm` = `AE14F94C...` identical to phase3_verified).
- `src/` : earlier generation, `src/rgie_core.asm` SHA-256 `5F2CE81208239491F98B2733A097C77C20300C914868C492A09ADEFEBA01BEA1`
  (39359 bytes, 2026-12-07 18:21) = `F:\rawrxd_rgie_alt_snapshot_20261207_183432\tree\rgie_core.asm`; it predates the ABI wrappers.
- `p2/` : genesis_core.asm, genesis_curriculum.asm, genesis_exec_graph.asm, ramf_proto.asm, docs and build scripts (not imported here; Phase 2 sources).
- `scripts/`, `out/`: verification scripts and receipts; the scripts are imported in a separate commit under `tools/rgie/phase3_scripts/` with provenance noted there.

## 3. Backups confirmed to exist on the PC (2026-12-08)
| folder | mtime (ET) | RGIE-relevant content |
|---|---|---|
| `F:\rawrxd_completion_backup_20261207_183722` | 2026-12-07 22:37 | 114 files; `rgie_core.asm.pre_ggloop_20261208_003049` (SHA-256 `98E1393FDA85BC46FF5B479C20A8D4334C6A8D0F99E5EDB01CFDA7EBD6D331DC`, 39576 bytes, 2026-12-08 00:22) - an earlier state of the working-copy lineage; no RGIE bridge sources |
| `F:\rawrxd_rgie_alt_snapshot_20261207_183432` | 2026-12-07 18:35 | 714 files, full `tree\` incl. `phase3_isolated*\rgie_core.asm.preserved` (`9A4AE0FD62E27BB44FAB0BDB6AEB4D40A7B95E4C6284A144F3AA38C1CE57B18D`, `5F2CE812...`) |
| `F:\rawrxd_rgie_alt_verify_20261207_183906` | 2026-12-07 18:49 | 558 files |
| `F:\rawrxd_rgie_work_20261207_175947` | 2026-12-07 23:20 | 4930 files |
| `F:\rawrxd_preserve2_20261207_182914` | 2026-12-07 19:34 | 658 files; `ALTERNATE_IMPLEMENTATION_kilo_emit_rgie_34\` |
| `F:\rawrxd_vault_20261207_173125` | 2026-12-07 22:07 | 422 files |

The bridge modules in the `rgie_alt_snapshot` copies are byte-identical to the phase3_verified ones (generator output of `emit_rgie_34.ps1`). The search for bridge-contract definitions across the F:\rawrxd and F:\rawrxd_* roots is reported in `docs/rgie/BRIDGE_ABI_PROPOSAL.md`.

## 4. Phase 2 import: `genesis_curriculum.asm` (Oh G decision 2026-12-08 02:46 ET)

Imported byte-identical to `src/asm/rgie/phase2/genesis_curriculum.asm` (blob written with `hash-object --no-filters`).

| | |
|---|---|
| source path | `F:\rawrxd\genesis_curriculum.asm` (owner's PC) |
| SHA-256 | `326CCCDA97636F7E729B1DC5FDE594C4415EBB266A14EF87E64C270235CF0BF9` |
| size / mtime | 24605 bytes, 2026-12-07 16:23:30 ET |
| identical copies | `F:\rawrxd_rgie_alt_verify_20261207_183906\p2\`, `F:\rawrxd_rgie_alt_snapshot_20261207_183432\_phase2_src\`, `F:\rawrxd_vault_20261207_173125\local_ip\files\`, `F:\rawrxd_vault_20261207_173125\other_local_changes\files\`, box `/workspace/rgie_alt/p2/` - only one version exists |
| includes / headers | none (`OPTION CASEMAP:NONE`, no `INCLUDE`); link-time externs `GenesisDictIntern`, `GenesisDictLookup`, `GenesisEdgeAdd`, `GenesisObserve`, `GenesisAim`, `GenesisStep`, `GenesisTraverseNeighbors` (genesis_core.asm, SHA-256 `4FCA0CEFC0D11D2473525622F7EEDBE880B1C2594209D51824801CD40C1EA462`) and `GenesisCompileAndRun` (genesis_exec_graph.asm, `8F7F0E867927C77DD662A53ACF813A55018A9ACDAB3E57B55EDEBE421F0E914F`). Those two are NOT imported (not includes; not in the brief). |

The repairs are separate commits on top of the import (see their messages for before/after SHA-256).
