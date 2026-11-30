# REAP R01–R27 Source-Backed Acceptance Ledger

Status legend: IMPLEMENTED (source present, fail-closed) · PARTIAL (framework present, integration/acceptance missing) · UNVERIFIED (needs GPU/real-model) · GAP (not found in source).
This ledger is source-backed from inspection of `src/reap/*`, `src/deep2/Reap*`, `tools/reap_*`. It is NOT a certification. `REAP_CERTIFIED=0`.

| ID | Requirement | Source location | Status | Remaining gap |
|----|-------------|-----------------|--------|---------------|
| R01 | Local model discovery + arch ID | `src/reap/reap_tensor_enum.cpp`, `ReapAutoFitIR.hpp`, `ReapAutoFitPolicy.hpp` | IMPLEMENTED | verify arch detection uses GGUF metadata (not filename) |
| R02 | Canonical tensor IR + arch-aware transform | `src/reap/ReapCanonicalIR.hpp`, `reap_verify_canonical.cpp` | IMPLEMENTED | — |
| R03 | Real calibration + expert-importance scoring | `src/deep2/ReapCalibrationState.hpp`, `ReapSaliencyAccumulator.hpp`, `evidence/reap_calibration*` | IMPLEMENTED | GPU calibration active (do not disturb) |
| R04 | Expert pruning + routing remap | `src/deep2/ReapMoETransformer.cpp:676-726`, `ReapRouteTracker.hpp` | IMPLEMENTED | — |
| R05 | Adaptive expert selection vs memory budget | `src/reap/ReapExpertSelection.hpp`, `ReapPlanner.hpp`, `ReapAutoFitPolicy.hpp` | IMPLEMENTED | — |
| R06 | Valid GGUF reconstruction + metadata | `src/deep2/ReapWriter.cpp` (atomic staging + verify) | IMPLEMENTED | — |
| R07 | Physical REAP (materialized) | `src/reap/ReapPhysicalReduce.cpp`, `ReapWriter`, `transformMoEGGUF` | IMPLEMENTED | Ollama export (R12) |
| R08 | Virtual REAP (load-time) | `src/reap/ReapRuntime.cpp:114-147`, `ReapMaterialize.hpp` | IMPLEMENTED | Deep2/Strata load-hook integration |
| R09 | Streaming REAP (expert paging) | `src/reap/ReapStreamingPipeline.hpp`, `ReapExpertResidency.hpp` | IMPLEMENTED (framework) | residency acceptance (GPU) |
| R10 | Native Deep2 integration | `ReapRuntime` + Deep2 load path | PARTIAL | wire Virtual/Streaming into Deep2 loader |
| R11 | Native Strata integration | Strata load path | PARTIAL | wire REAP modes into Strata |
| R12 | Ollama-compatible physical export | `tools/reap_ollama_export.hpp` (Modelfile) + `ReapWriter` | IMPLEMENTED (CPU) | R12-10 Ollama import + coherent gen (GPU) |
| R13 | GPU calibration + execution | `ReapCalibrationState`, GPU kernels | PARTIAL | active calibration; GPU acceptance |
| R14 | CPU calibration + execution | `tools/ReapCpuCapture.hpp`, `src/reap_replay_cli.cpp` | IMPLEMENTED | — |
| R15 | Single/multi-GPU | `ReapDeviceReservation.hpp`, residency | PARTIAL | multi-GPU acceptance |
| R16 | RAM/VRAM/storage budgeting | `ReapDeviceReservation.hpp`, `ReapPhysicalPolicy.hpp`, `tools/reap_size_budget.hpp` | IMPLEMENTED | — |
| R17 | Checkpoint/resumable calibration recovery | `tools/reap_calib_checkpoint.hpp` (primitive) | IMPLEMENTED (CPU) | R17-14 production owner integration + real-model recovery |
| R18 | Tokenizer/chat-template/tool-call preservation | `ReapMoETransformer.cpp:193` (bounded tokenizer) | PARTIAL | verify template/tool-call round-trip |
| R19 | Independent numerical parity | `src/deep2/reap_zero_parity_test.cpp`, `tools/reap_q6k_q8k_oracle.*`, `tools/reap_activation_replay.*` | IMPLEMENTED (CPU) | GPU parity (P7) |
| R20 | Coherent multi-token generation | — | UNVERIFIED | GPU; 16.61 GB Kimi artifact |
| R21 | Quality-retention benchmarks | — | UNVERIFIED | real-model A/B |
| R22 | Long-context + persistent KV | residency/KV paths | PARTIAL | acceptance |
| R23 | Agentic/autonomous inference compat | runtime | PARTIAL | acceptance |
| R24 | Auto-process eligible >16 GB models | `tools/reap_size_budget.hpp` + P5 inventory | PARTIAL | auto pipeline + per-model plans |
| R25 | Native CLI + IDE config integration | `src/reap_replay_cli.cpp`, `ReapRuntimePlan.hpp` | PARTIAL | IDE config surface |
| R26 | Sustained execution + leak testing | — | UNVERIFIED | long-run harness (A6) |
| R27 | Full regression + reproducible certification | `tests/reap_*`, `tools/reap_*_test.cpp` | PARTIAL | unified acceptance (A6) |

## Confirmed gaps (no source found)
- (none remaining — R12 and R17 now have CPU implementations; both need GPU/real-model acceptance and, for R17, production-owner integration.)

## GPU-dependent (queued, not run)
- R12 compressed-artifact import + coherent gen, R19 GPU parity, R20 coherent generation, R21 quality, R22/R23 acceptance, R26 sustained, R27 certification.

## CPU-capable additions this campaign
- Independent Q6_K×Q8_K oracle + B04 matrix (`tools/reap_q6k_q8k_oracle*`).
- Activation capture/replay + three-way + diagnostic VAL-051.11 gate (`tools/reap_activation_replay*`).
- Output-size accounting + explicit rejection (`tools/reap_size_budget*`).

`REAP_PRIORITY=P0_EXCLUSIVE` · `IDE_DEVELOPMENT=PAUSED` · `REAP_CERTIFIED=0` · `PROMOTE=0` · `CERTIFIED=0` · `RELEASE=HELD`.