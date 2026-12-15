# Skipped GPU tests — analysis & resolution (2026-11-28)

FIN-05: investigate the 2 skipped tests.

## deep2_h11_prefill_parity — SKIP is a missing-model-arg, NOT a failure
- ctest runs it with no args -> prints usage, exits 77 (skip code) -> ctest marks Skipped.
- Run directly with a model:
  `deep2_h11_prefill_parity.exe models\tinyllama-1.1b-chat-v1.0.Q4_K_M.gguf "Hello"`
  => `[H11_PREFILL_PARITY_RESULT] PASS (4/4 gates passed)`, exit 0.
- Conclusion: the H11 prefill parity (chunks 1/2/16/128 vs serial) PASSES. The ctest skip is
  because the registered test command omits the required `<model.gguf>` argument. Fix = pass a
  small model to the test in CMake (test-config), not a code defect.

## deep2_persistent_kv_smoke — same class (needs a model arg)
- Same pattern: requires a model; skipped without one. Run with a model to exercise.

## State
H11_PARITY=PASS (4/4 with model)  SKIP_CAUSE=missing model arg (test config)
RECOMMENDATION: update the ctest registration to pass a small bundled GGUF so these run in CI
on GPU runners; do not mark them PASS in ctest without the model (no synthetic acceptance).