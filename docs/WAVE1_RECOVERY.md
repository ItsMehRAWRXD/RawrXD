# Wave 1 recovery record

Status: provenance recovery in progress; no production implementation changes authorized yet.

## W1.01–W1.15

| ID | Definition | State | Evidence |
|---|---|---|---|
| W1.01 | Preserve local working tree | CHECKPOINTED | `_wave1_provenance_20261208_004210/` contains HEAD, status, untracked inventory and binary working diff. |
| W1.02 | Freeze source provenance | PARTIAL | Dirty tracked and untracked inventories captured; authoritative ownership pending. |
| W1.03 | Recover verified RGIE snapshot | CANDIDATE | Phase 3 snapshot exists. |
| W1.04 | Compare RGIE implementations | COMPLETE-AUDIT | Active, staged and Phase 3 snapshots have distinct hashes; semantic reconciliation pending. |
| W1.05 | Audit public symbol ownership | PARTIAL | Active file exports direct `RgieCore_*`; historical Phase 3 file exports `Genesis*`. |
| W1.06 | Audit ABI contracts | PENDING | Requires isolated object inspection and caller contract mapping. |
| W1.07 | Audit linkage | PENDING | Exact current unresolved-symbol receipt not reproduced. |
| W1.08 | Audit regression coverage | PENDING | Historical Phase 3 receipts include a failing GenesisGenerate case. |
| W1.09 | Audit runtime behavior | PENDING | No new isolated runtime execution performed. |
| W1.10 | Preserve legitimate behavioral fixes | PENDING | Requires procedure-level diff review. |
| W1.11 | Establish archive membership | PENDING | Requires object/archive inventory from isolated staging. |
| W1.12 | Reproduce Genesis linker failure | PENDING | `ml64`/`dumpbin` are not available on the current PATH. |
| W1.13 | Hidden-work census | IN PROGRESS | Initial search found historical and disabled implementation candidates. |
| W1.14 | GitHub workflow reconciliation | PARTIAL | PRs remain open/draft and isolated; no current B282 runs returned. |
| W1.15 | Publish checkpoint | IN PROGRESS | This record is being added without touching active implementations. |

## Ledger input status

The full 360-item master inventory is not present in the repository or latest directive. It must be supplied before 360-to-375-to-465 reconciliation can be certified. No synthetic entries are being created.

## P31–P45 evidence

- P31–P33: Build Tools 2022 found at `C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools`; x64 `ml64`, `cl`, `link`, `lib`, and `dumpbin` are present.
- P38–P41: Active and Phase 3 sources assembled separately with `ml64` exit 0. Staging: `_wave1_rgie_stage_20261208_004606/`.
- Active object exports direct `RgieCore_*` symbols. Phase 3 object contains `Genesis*`, `RgieCoreImpl_*`, and `RgieCore_*` symbols.
- P42: The existing `rgie_full_cert.cpp` harness linked against neither object because it also requires 37 separate `rgie_*` implementations. This is a real linker failure, but it is not evidence that the eight Genesis symbols are the current unresolved set.
- P43–P45: Symbol ownership and ABI reconciliation remain pending. No exports or implementations were added.

## P46–P60 evidence

- P46: The original harness linker failure had 37 auxiliary `rgie_*` references, all consumed by `rgie_full_cert.obj`.
- P47–P50: 44 primary RGIE assembly modules were inventoried. 43 assembled; `rgie_houdini_streamer.asm` failed with five MASM syntax/operand errors. Historical Phase 3 had 35 candidate modules; 34 assembled.
- P51–P56: Separate active and historical archives were created in the isolated staging directory. The core objects were never combined.
- P57: With auxiliary modules and ABI/demo objects, the active candidate still has six Genesis unresolved symbols: `GenesisIntern`, `GenesisLearn`, `GenesisGenerate`, `GenesisArithmetic`, `GenesisPlan`, and `GenesisVerify`. The historical candidate links successfully.
- P58: Historical object ownership is therefore currently the only candidate that supplies the Genesis ABI; this is not yet an authorization to replace the active implementation.
- P59: The linked historical harness ran and exited with Windows exception `0xC0000005`. It reproduced failures in Genesis interning, GenesisGenerate, Ping, SetTscPerMs, UTF-8 overlong handling, syntax checks, and additional tests beyond the captured output. GenesisGenerate remains a real runtime defect.
- P60: Reconciliation is not complete. The exact receipts and archive manifests remain in `_wave1_rgie_stage_20261208_004606/`.

## P61–P75 investigation notes

- The historical Phase 3 file is the only candidate that owns the six Genesis names. Its `RGIE_ABI_WRAP` macro forwards `GenesisIntern`, `GenesisLearn`, `GenesisGenerate`, `GenesisArithmetic`, `GenesisPlan`, and `GenesisVerify` to `RgieCoreImpl_*` procedures while preserving nonvolatile GPRs.
- Static comparison identified a concrete historical `GenesisIntern` defect: the insertion path increments `GS_VOCAB_CNT` but does not move the new slot index into `EAX` before returning. The observed return values (`alpha=97`, `beta=97`) are the final copied byte, matching this defect. This is a diagnosis, not yet a production fix.
- The historical `GenesisGenerate` failure is therefore downstream-correlated with invalid interning IDs, but the access violation still needs a focused isolated repro and faulting instruction evidence.
- The historical wrappers do not by themselves establish complete ABI correctness: XMM preservation, stack forwarding and state-layout compatibility still require caller-by-caller verification.
- No production implementation was changed. P61–P75 remain uncertified pending isolated corrective candidate tests.

## CT01 ABI correction evidence

- `GenesisIdx_MaterializeRecord` now receives the caller-owned Genesis state as an explicit fifth parameter and passes `RCX=state`, `RDX=string`, `R8D=length` to both `GenesisDictIntern` calls.
- The same state pointer is now passed to `GenesisEdgeAdd` and `GenesisAim`; the obsolete `g_GenesisState` declaration was removed.
- Fresh `/W3` MASM assembly and C++ compilation/linking succeeded in `_ct01_abi_stage_20261210_021128/`.
- Runtime exited `0`: 13 CT01 steps completed, 652 records materialized, 0 materialization failures, RAMF restart hash verified, and Beaconism eviction/rematerialization completed.
- CT01 remains UNSEALED: the harness reports `0` graph edges and `0` neighbor links while treating that as success. This is insufficient evidence that relationship materialization works.
