# GPU Forward-Logit Parity — Raw Execution Evidence

STATUS: RAW EXECUTION EVIDENCE — NOT A CERTIFICATION VERDICT
This file records actual measured test output. It does not assert Gate2 C7
certification. Certification status remains with the authorized authority.

## Provenance (bound to the executed revision — do not rewrite)
- source_revision : e3edf36c42a37c8ffa8015ddbaaad4c677b29857
- model           : tinyllama-1.1b-chat-v1.0.Q4_K_M.gguf
- model_sha256    : 9FECC3B3CD76BBA89D504F29B616EEDF7DA85B96540E490CA5824D3F7D2776A0
- gpu_device_0    : AMD Radeon AI PRO R9700 (deviceID 0x7551), Vulkan 1.4
- gpu_device_1    : AMD Radeon RX 7800 XT (deviceID 0x747e), Vulkan 1.4
- build           : MSVC 14.44.35207, Release, CMake VS 17 2022 generator
- build_tree      : C:\rawrxd_msvc_build
- timestamp       : 2026-12-07

## Measured results (verbatim)

### q4_0_gpu_parity_test
- VulkanCompute initialization: PASS
- GPU GEMV dispatch: PASS
- Maximum absolute error (overall): 0.000000
- Maximum relative error (overall): 0.000000
- exit code: 0

### deep2_multitoken_decode_parity
- S03_DECODE_LOGIT_PARITY maxAbs=0.000000000e+00 maxRel=0.000000000e+00 nonFinite=0 steps=8
- S03_TOKENS_REFERENCE 263 4272 393 756 1063 528 10501 491
- S03_TOKENS_ACTUAL    263 4272 393 756 1063 528 10501 491
- S03_TOKEN_MATCHES=8/8 minTop1Margin=3.523731232e-02 failures=0
- S03_SUMMARY prefill_parity=PASS decode_parity=PASS decode_logit_parity=PASS failures=0
- exit code: 0

### native_logit_parity_test
- NATIVE_LOGIT_PARITY_TEST=PASS
- exit code: 0

## Interpretation limits
- Exact parity is demonstrated for the tested 8 decode steps on this model.
- This does NOT establish universal model parity, dual-GPU distribution, or
  sustained production reliability.
- CPU fallback observed during these runs: 0.