# Skipped-test closure — 2026-11-28

#7 deep2_h11_prefill_parity: CLOSED.
- Requires configure-time env DEEP2_H11_MODEL (add_test expands $ENV at configure).
- Command: set DEEP2_H11_MODEL=F:\rawrxd\models\tinyllama-1.1b-chat-v1.0.Q4_K_M.gguf; ctest -R deep2_h11_prefill_parity --timeout 600.
- Result: Passed 188.40 s (H11-P1..P4, CPU reference).

#73 deep2_persistent_kv_smoke: CLOSED.
- Runtime env RAWRXD_PERSISTENT_KV_MODEL=tinyllama path.
- Result: Passed 34.42 s.

Serial baseline after closure: 92/93 pass, 0 skips, 1 fail (#74).