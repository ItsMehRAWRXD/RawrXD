# Wave 11: native semantic dialogue evidence handoff

## Scope and source availability

The Windows transcript dated 2027-01-02 reports `genesis_semantic_unified.exe`, SHA-256 `B437FDC8E8C67EF7195C74FAFF6527889B3003D182B8DEA82B7BD8A429BA0226`, 417,792 bytes, KERNEL32-only imports, 12/12 DLG, 21/21 KT, and 6/6 partial-page restart results. It reports the unified 100,123-turn stress still running. These are externally reported results, not host-reproduced native results. The actual Digest sources, `gd_unified.c`, `build_unified.py`, canonical `run_dlg_gates.py`, and KT/stress exam scripts are not furnished in the parity branch material. Do not recreate these from the transcript or substitute component tests for native exams.

## Repository change

Correct the reported Windows console-launch regression by using `0x08000008` for the dialogue test child. Trace schema 4 records this launch policy. The independent auditor accepts legacy schema 2 and 3 receipts under their own historical policies; legacy acceptance is not evidence of console isolation. Schema 4 rejects mixed or legacy flags. Linux tests: 7 capture + 18 audit pass; 1 real Windows console API test skipped. The new code has not been executed on Windows in this environment.

## Windows verification (real candidate only)

Use the actual local build procedure from `E:\Genesis_Digest\build_unified.py` (the exact build arguments must come from that source). Run from a Windows checkout of either parity branch, with the actual executable and dictionary path. Example for the already reported candidate, substituting the actual paths:

```powershell
python tests/verify_genesis_native_dialogue.py --exe 'E:\Genesis_Digest\genesis_semantic_unified.exe' --dictionary 'E:\Genesis_Digest\dictionary.bin' --expected-sha256 B437FDC8E8C67EF7195C74FAFF6527889B3003D182B8DEA82B7BD8A429BA0226 --output 'E:\Genesis_Digest\receipts\wave11-dlg01-v4'
```

For a newly built candidate, use its actual SHA-256 instead of the historical SHA. This runner checks identity, runs Windows harness tests, captures real DLG01 outputs, independently rescores them, checks identity again, and records stage exit codes and log hashes. It fails if an exam exits nonzero. It does not run the absent canonical full DLG, KT, partial-page or 100,123-turn suites; those must be performed using the actual scripts and exact same candidate and dictionary.

## Required source handoff

Supply the native GD tree including headers and assembly, `build_unified.py` with its inputs, dictionary and canonical functional exam scripts plus raw JSON receipts. Incorporate the actual unified source after source review, rebuild in a Windows MSVC/MASM checkout, and independently verify functional transfer, dialogue, restart persistence and stress on that candidate. Retain `PROMOTE=0 CERTIFIED=0 RELEASE=HELD` until evidence supports changed judgments. No 224-gate closure is claimed here.

For actual independently exported stress records, Wave 10 already provides `tests/genesis_episode_audit.py`. Point its `--exe` at the exact candidate tested above, and provide the original inputs, observed episode records, fresh-process recall records and run manifest described in `acceptance/parity_wave10/README.md`. Do not create those exports from expected values. The auditor is a comparison of supplied evidence, not a substitute for the native stress execution.
