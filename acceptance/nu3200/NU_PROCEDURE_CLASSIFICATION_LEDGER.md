# NU Procedure Classification Ledger & Artifact Audit

**Separate from Fabric's 77-procedure ledger** (`acceptance/nu3200/FABRIC_PROCEDURE_CLASSIFICATION_LEDGER.md`).
**Branch:** `nu/combiner-masm-20261226` (branched off `origin/fabric/nu3200-masm-20261226` @ `760487be43fad4f0489e2ea5542e07154d1fbcf7`).
**Date:** 2026-12-26 (America/New_York).
**Hold Flags:** `PROMOTE=0`, `CERTIFIED=0`, `NU_CERTIFIED=0`, `RELEASE=HELD`, `COMBINER_SEMANTICS=ORACLE_REQUIRED`.

---

## 1. Filesystem Artifact Scan (C: through G:)

Target filenames containing `gguf_3200g`, `header_dump`, `nu_combin`, or `nuimpl` with extensions `.exe`, `.pdb`, `.obj`, `.asm`, `.json` (skipping `C:\Windows`, `C:\Program Files*`, `$*`, `.git`, `node_modules`, `.cache`, capped at 150 s/drive):

| Drive | Hits | Directories Scanned | Elapsed (s) | Timed Out | Result |
|---|---:|---:|---:|---|---|
| C: | 0 | 276,667 | 91.1 | No | **not found** |
| D: | 0 | 365,536 | 150.0 | Yes (cap) | **not found** |
| E: | 0 | 166,893 | 34.7 | No | **not found** |
| F: | 0 | 285,985 | 150.0 | Yes (cap) | **not found** |
| G: | 0 | 260,627 | 150.0 | Yes (cap) | **not found** |

Combined with the earlier read-only scan of all 624,158 Git objects and 43 stashes: **no original NU combiner binary, PDB, or `gguf_3200g_header_dump` exists on this machine or in Git history.**

---

## 2. Reconciliation of Codex Audit (`160dbe6beb`)

Branch `codex/fabric-nu-implementation-audit-20261226` @ `160dbe6beb` (`acceptance/nu3200/FABRIC_NU_IMPLEMENTATION_GAP_AUDIT.md`) audited unrepaired code at `816fc5b7b0`:

| Codex Audit Finding | Status on `origin/fabric/nu3200-masm-20261226` (`760487be43`) |
|---|---|
| P0: Fabric paging & lease broken read arg setup / cursor / generation 0 | **RESOLVED** on `760487be43` (unified 64B `PAGE_ENTRY`, shared acquisition path, monotonic nonzero generation, verified by K0–K6) |
| P0: Shard table capacity 64 | **RAISED** to `FABRIC_MAX_SHARDS = 256` on `760487be43` |
| P0: CNG `BCryptGetProperty` ABI defect | **RESOLVED** on `760487be43` (SHA-256 KATs + streaming CNG verified) |
| P0: GPU module is host-memory placeholder | **STILL CPU-ONLY** (`GPU_BACKEND_CPU_DISABLED`; truthfully reported by NU Combiner Router) |
| P1: `combo_to_tensor_index.py` / inferred spans | **RESOLVED IN MASM** via `FabricGgmlCalcTensorBytes` exact row-geometry calculation |
| Missing NU Combiner / Oracle | **CONFIRMED** — implemented as `NEW-DEFINED` `NU_COMBINER_CONTRACT_V1`; original NU semantics remain `ORACLE_REQUIRED` |

---

## 3. Baseline Procedure Classification (27 Procedures Across 11 Files)

**Baseline Summary:** **23 REAL**, **4 STUB**, **0 SIMULATED**, **0 UNREACHABLE** (27 total).
**Post-Repair Summary:** **27 REAL**, **0 STUB**, **0 SIMULATED**, **0 UNREACHABLE** (all 4 Greed stubs repaired in place in `src/asm/convergence/greed_shards.asm` and `src/asm/convergence/greed_duplicates.asm`).

| # | File | Procedure | Lines | Baseline | Post-Repair | Callers (in `src/asm/convergence/`) |
|---:|---|---|---|---|---|---|
| 1 | `nu_acceptance.asm` | `nu_min_execute` | 52–92 | REAL | REAL | `nu_acceptance.asm:195`, `nu_convergence_test.asm:185` |
| 2 | `nu_acceptance.asm` | `nu_min_verify` | 98–145 | REAL | REAL | `nu_acceptance.asm:199`, `nu_convergence_test.asm:189` |
| 3 | `nu_acceptance.asm` | `mainCRTStartup` | 151–384 | REAL | REAL | Entry point (`/ENTRY:mainCRTStartup`) |
| 4 | `nu_compose_native.asm` | `nc_execute` | 32–144 | REAL | REAL | `nu_induction_test.asm:126`, `nu_convergence_harness.c:649,653,1121,1128` |
| 5 | `nu_convergence.asm` | `nu_context_init` | 26–55 | REAL | REAL | `nu_acceptance.asm:161`, `nu_convergence_test.asm:153` |
| 6 | `nu_convergence.asm` | `nu_cancelled` | 62–83 | REAL | REAL | `nu_convergence.asm:183,228,268,303`, `nu_convergence_harness.c:329,354,372,389,923` |
| 7 | `nu_convergence.asm` | `nu_dispatch` | 90–376 | REAL | REAL | `nu_acceptance.asm:228,251,269,284,300`, `nu_convergence_test.asm:221,242,258,271,285`, `nu_convergence_harness.c` |
| 8 | `nu_convergence.asm` | `nu_select_acquisition` | 384–509 | REAL | REAL | `nu_convergence_harness.c:418,419,1004,1021,1028,1035` |
| 9 | `nu_convergence.asm` | `nu_can_promote` | 517–560 | REAL | REAL | `nu_acceptance.asm:319,333`, `nu_convergence_test.asm:301,313`, `nu_convergence_harness.c` |
| 10 | `nu_convergence_test.asm` | `nu_min_execute` | 46–85 | REAL | REAL | `nu_convergence_test.asm:185` |
| 11 | `nu_convergence_test.asm` | `nu_min_verify` | 92–139 | REAL | REAL | `nu_convergence_test.asm:189` |
| 12 | `nu_convergence_test.asm` | `mainCRTStartup` | 145–364 | REAL | REAL | Entry point (`/ENTRY:mainCRTStartup`) |
| 13 | `nu_final.asm` | `nf_init` | 26–58 | REAL | REAL | `nu_convergence_harness.c:13` (library export) |
| 14 | `nu_final.asm` | `nf_candidate_valid` | 76–131 | REAL | REAL | `nu_final.asm:271`, `nu_convergence_harness.c:499,500,556` |
| 15 | `nu_final.asm` | `nf_acquire` | 147–401 | REAL | REAL | `nu_convergence_harness.c:518,519,750,1154,1175,1186,1203` |
| 16 | `nu_induction.asm` | `ni_eval` | 48–232 | REAL | REAL | `nu_compose_native.asm:113`, `nu_induction.asm:283`, `nu_induction_test.asm:99,113`, `nu_convergence_harness.c` |
| 17 | `nu_induction.asm` | `ni_match` | 240–313 | REAL | REAL | `nu_induction.asm:372,396`, `nu_convergence_harness.c:623,640,645` |
| 18 | `nu_induction.asm` | `ni_discover` | 321–421 | REAL | REAL | `nu_induction_test.asm:62,75,88`, `nu_convergence_harness.c` |
| 19 | `nu_induction_test.asm` | `mainCRTStartup` | 50–220 | REAL | REAL | Entry point (`/ENTRY:mainCRTStartup`) |
| 20 | `nu_registry.asm` | `nu_registry_find` | 21–64 | REAL | REAL | `nu_convergence_harness.c:456,457` |
| 21 | `nu_registry.asm` | `nu_registry_bind` | 73–191 | REAL | REAL | `nu_convergence_harness.c:456,466,1041,1058` |
| 22 | `nu_stream_bridge.asm` | `nu_stream_run` | 42–185 | REAL | REAL | Exported in `genesis_nuun.lib` (0 in-tree callers) |
| 23 | `greed_shards.asm` | `gi_parse_shard_index` | 25–48 | **STUB** | **REAL** (repaired in place) | `greed_duplicates.asm:gi_group_shards`, `nu_combiner_accept.asm:G1` |
| 24 | `greed_shards.asm` | `gi_validate_shard_group` | 56–81 | **STUB** | **REAL** (repaired in place) | `gd_inventory_test.asm:515`, `nu_combiner_accept.asm:G2` |
| 25 | `greed_duplicates.asm` | `gi_digest_equal` | 22–56 | REAL | REAL | `gd_inventory_test.asm:416,437,461,471`, `greed_duplicates.asm:gi_group_duplicates`, `nu_combiner_accept.asm:C4` |
| 26 | `greed_duplicates.asm` | `gi_group_duplicates` | 68–113 | **STUB** | **REAL** (repaired in place) | `gd_inventory_test.asm:494`, `nu_combiner_accept.asm:G3` |
| 27 | `greed_duplicates.asm` | `gi_group_shards` | 126–161 | **STUB** | **REAL** (repaired in place) | `nu_combiner_accept.asm:G4` |

---

## 4. Read-Only Baseline Test Results (`E:\rawrxd-nu-audit\scratch_nu_tests`)

All 17 convergence/greed MASM modules assembled cleanly with `ml64 /nologo /c /W3 /WX` (exit 0) and `genesis_nuun.lib` built (exit 0):

| Binary | Entry Point | Link Exit | Run Exit | Notes |
|---|---|---:|---:|---|
| `nu_induction_test.exe` | `mainCRTStartup` | 0 | **0** | PASS |
| `nu_convergence_test.exe` | `mainCRTStartup` | 0 | **0** | PASS |
| `gd_inventory_test.exe` | `gd_inventory_entry` | 0 | **0** | PASS (baseline stubs only checked null/GI_OK) |
| `nu_acceptance.exe` | `mainCRTStartup` | 0 | **2** | FAIL at Test 1 (`test_fail_2`) |

---

## 5. Dirty & Unallocated Counts

- **`F:\rawrxd` Working Tree (read-only, untouched):** `dirty = 4`, `untracked = 7,741` (`total = 7,745`), `stashes = 43`.
- **Logical Address Space Unallocated / Unbacked Bytes:**
  - Logical Capacity: `3,200 GiB = 3,435,973,836,800 B` (`032000000000h`).
  - **Kimi K2 Q4_K_M (13 shards):** Physical files = `621,245,224,864 B` (encoded tensor payload = `621,238,241,280 B`, 1,096 tensors). **Unbacked / UNMAPPED = `2,814,728,611,936 B` (81.92%)**.
  - **DeepSeek-R1 Q4_K_M (11 shards):** Physical files = `404,430,188,064 B` (encoded tensor payload = `404,424,884,224 B`, 1,025 tensors). **Unbacked / UNMAPPED = `3,031,543,648,736 B` (88.23%)**.
