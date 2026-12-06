# Z03-B Recording-Ownership Certification Receipt

Date: 2026-12-05
Branch: integration/combined-2026-11-25
Authoritative pushed HEAD (pre-change): 439eb4385b22b03fd94f85e0b2bcf6871ce349f7

## Change
Canonical format-aware recording policy for externally owned (caller-owned / package-backed) fused execution.
File: src/deep2/Deep2Engine_GpuForward.cpp

- LayerRecordingPolicy { NativeFused, OwnedHostConsumerBoundaries }
- weightHostMediated()      -> BF16 / MXFP4 usable weights
- layerRequiresHostConsumerBoundary(lw) -> any of wq/wk/wv/wo/wGate/wUp/wDown host-mediated
- selectRecordingPolicy(bool)
- Single-range (forwardGpuContiguousRange): range scan forces owned per-layer boundaries when any layer is host-mediated; native-only ranges keep the single fused recording. Trace: [Z03B_RECORDING_POLICY] range ...
- Multi-GPU (forwardGpuMultiGpuRange): INDEPENDENT per-slot policy (slotRequiresHostBoundary -> slotFused) without mutating shared fusedOptIn; native-only slots stay fused even when another slot needs boundaries. Trace: [Z03B_RECORDING_POLICY] slot=...
- Fail-closed guard in the BF16/MXFP4 host MatVec branch: if (!ownRecording) -> explicit reject (no stale/zero arena consumption, no silent CPU fallback).

## Build
Release build PASS (build-n02, Ninja/MSVC, vcvars64).
Executable: build-n02/bin-msvc/rawr-reap.exe
SHA256: F8FCE1C643D9A270F9D53CE5671582777C3466BAB6F984FA0B47EEA19369BC39
Size: 51986432 bytes
Built: 2026-12-05 12:16:48

## Runtime regression (original BF16 model)
Model: E:/reap_prod/sources/tinyllama-original/tinyllama-original-bf16.gguf (2099.8 MB)
Invocation: rawr-reap.exe runtime <model> --target "1B/1" --token-ids "1" --max-tokens 1
Env: RAWRXD_SNAPSHOT_LAYERS=1
Runtime exit: 0
Capture: capture5/ (22 __gpu_snap_pos0_prefill_layerNNN.bin, 8288 B each)
Header validated: magic RDXLSNAP, tokenPosition=0, layerCount=1, hiddenDim=2048 (96 B header + 8192 B FP32 payload)
Extracted payloads: prod5/t0_lN_h.bin (22 files, 8192 B each)
Comparator: activation_compare.exe ref prod5 1e-3 1e-3 -1 residuals

Result:
EXPECTED_RECORDS=22 COMPARED_RECORDS=22 WITHIN_TOLERANCE=22 MISSING_REQUIRED_RECORDS=0
EXCLUDED_REFERENCE_RECORDS=158 FIRST_DIVERGENCE=NONE
WORST_REL=1.002e-05 WORST_ABS=1.526e-04
SCOPED_COMPARE_STATUS=PASS
ACTIVATION_COMPARE_PASS

Normal single-GPU receipt status=PASS; no Z03B reject; no CPU inference fallback (only FALLBACK_DEDUP GPU dedup).

## Standalone package observation (batch 083 target, separate from Z03-B)
Command: rawr-reap.exe reapself forward tinyllama.reapsc --tokens 1
Observed: package loads, reaches forwardTokenAllLayers, dumps embedding, then stalls after RoPE (log frozen).
This is the standalone-package stall to be instrumented in batch 083; it is on the forwardTokenAllLayers path, not the Z03-B forwardGpuContiguousRange path.

## Not yet certified (open)
ZB01-ZB10 recording-policy fixtures; Z03-B before/after runtime fixture; package-backed host-mediated (BF16) certification (no BF16 standalone package available); explicit dual-GPU run; RB01-RB10; GEMV01-GEMV10; full-logit capture; comparisons A-E; sequences 1/2/4/8/32; tokenizer; semantic baseline; MXFP4; adaptive 629/750/1139 MB re-evaluation; full fresh regression.