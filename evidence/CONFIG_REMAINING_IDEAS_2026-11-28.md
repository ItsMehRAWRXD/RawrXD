# Remaining Configuration Ideas — 2026-11-28

HEAD: a5332ec25e (branch in sync with origin)
Status: 8/8 milestones implemented; this is the list of ideas still required to make the
configuration subsystem authoritative and "fully finished", not a re-audit of the milestones.

Delta at a5332ec25e: M-FIN-01 root cause is GPU-vs-host (M-FIN-02); the parity test passes
exactly (maxAbs 0) with the GPU path disabled. The remaining failure is therefore a GPU
correctness defect, not a configuration defect.

## A. Remaining ideas (ranked)

| ID | Idea | Evidence | Acceptance impact |
|---|---|---|---|
| R-01 | Make ConfigStore the only runtime configuration authority. Today it is used only by tests; the IDE still parses rawrxd.config.json through its own loader in src/win32app/Win32IDE_Core.cpp. | `rg ConfigStore src` -> only src/config + tests | CONFIG_SCHEMA nominal, not authoritative |
| R-02 | Implement deterministic precedence (exe < system < user < env). AppPaths resolves env then defaults only. | src/config/AppPaths.cpp | portability across machines |
| R-03 | Persist backend selection (Deep2 / Strata / Ollama) and selected model; no write path exists. | no config write callers outside tests | persistent selection |
| R-04 | Reject an explicitly selected backend that is unavailable instead of falling back. | no validation hook | SILENT_BACKEND_SUBSTITUTION=0 |
| R-05 | Unify model discovery: Win32IDE_ModelDiscovery only scans a caller path and logs; it does not use ModelDiscovery or registry.json. | src/win32app/Win32IDE_ModelDiscovery.cpp | MODEL_REGISTRY not consumed |
| R-06 | Reconcile the 5 registry entries with no on-disk file and the unknown quantization of model.gguf. | registry v15: 23 entries, 18 available | MODEL_REGISTRY=RECONCILED |
| R-07 | Complete provenance for the 5 acquisition entries with no source URL/license. | acquisition.json: 13/18 known | MODEL_PROVENANCE=VERIFIED |
| R-08 | Use DPAPI protect/unprotect for a real secret field; no config field consumes it. | ConfigStore::protectSecret has no caller | credential handling |
| R-09 | Execute the Vulkan product CI and publish receipts; the workflow exists but has no run. | .github/workflows/product-tests.yml | VULKAN_CI=PASS |
| R-10 | First-run bootstrap: create a default config from the installed template and migrate it; install only ships a template. | cmake/Install.cmake | clean-machine install |
| R-11 | Wire env conflict validation into startup so unknown/conflicting RAWRXD_* names are rejected early. | scripts/validate_env_conflicts.ps1 has no runtime caller | ENV_REFERENCE=COMPLETE |
| R-12 | Push the 6 local commits. | `git log origin..HEAD` | provenance/reproducibility |
| R-13 | Resolve deep2_multitoken_decode_parity (#74). Root cause is GPU-vs-host (M-FIN-02); GPU-off parity is exact (maxAbs 0). | ctest 89/90; a5332ec25e | UNRESOLVED_TEST_FAILURES=0 |
| R-14 | Close skips #7/#73 with real model execution. | SKIP_RETURN_CODE 77 | CTEST=ALL PASS |

## B. Acceptance target vs current

| Target | Current |
|---|---|
| PRODUCT_PRESET | PASS |
| PRODUCT_TEST_PRESET | PASS |
| VULKAN_CI | UNVERIFIED (no runner receipt) |
| CONFIG_SCHEMA | PASS (not yet authoritative) |
| CONFIG_MIGRATION | PASS |
| MODEL_REGISTRY | PARTIAL (18/23 available, 1 quant unknown) |
| ENV_REFERENCE | COMPLETE (690 vars) |
| PORTABLE_INSTALL | PASS |
| MODEL_PROVENANCE | PARTIAL (13/18) |
| HARDCODED_PATHS | 0 in production code (remaining hits are docs/logs) |
| UNRESOLVED_TEST_FAILURES | 1 (#74) |
| STUBS | 0 |
| CONFIG_CERTIFIED | 0 |

## C. Minimum path to fully finished

1. Route Win32IDE_Core.cpp through ConfigStore; delete the duplicate parser (R-01).
2. Add precedence + first-run bootstrap + atomic selection persistence (R-02, R-03, R-10).
3. Consume ModelDiscovery/registry in Win32IDE_ModelDiscovery (R-05).
4. Reconcile registry/provenance and document model.gguf (R-06, R-07).
5. Wire env validation at startup (R-11).
6. Run CI and attach receipts (R-09); push commits (R-12).
7. Fix #74 and close #7/#73 with real evidence (R-13, R-14).

## D. Posture

CERTIFIED=0 RELEASE=HELD PROMOTE=0 PUSHED=0. No gate promoted by this list.