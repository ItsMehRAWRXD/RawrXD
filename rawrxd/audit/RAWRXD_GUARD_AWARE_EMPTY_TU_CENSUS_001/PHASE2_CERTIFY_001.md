# RAWRXD_GUARD_AWARE_EMPTY_TU_CERTIFY_001 — two-phase, closing

Date: 2026-10-05
**VERDICT = PASS** (exit 0), non-vacuous.

```ini
TEXTUAL_LEAK_DECLARATIONS       = 24
GENERATED_TARGETS_RESOLVED      =  3
CONFIGURED_TARGETS_TOTAL        = 347
NO_TARGET_CREATED               = 21
LIVE_TARGETS                    =  3
GUARDED_LIVE_TARGETS            =  3
UNGUARDED_LIVE_FALSE_GREENS     =  0
GUARD_SITES_TOTAL               =  4      (1 STRICT, 3 REPORT)
GUARD_IMPLEMENTATIONS           =  1
JOIN_INPUT_MISSING              =  0
DECLARATIONS_CLASSIFIED         = 24
VACUOUS_PASS_POSSIBLE           =  0
D7_STRUCTURAL_INVARIANT         = HOLDS
CONFIGURE_PHASE_RESULT          = MANIFEST_ONLY
CERTIFICATION_PHASE             = POST_GENERATION
```

## Correction to my own prior report

**`RawrXD-Crypto` is not a target.** `grep RawrXD-Crypto` over the generated
target list returns **0 lines**. Its enclosing block never executes in the default
configuration, so the library is never created and it produces **no false green at
all**.

```ini
previously reported   LIVE_TARGETS = 4   (incl. RawrXD-Crypto as "first artery")
now measured          LIVE_TARGETS = 3
  address_resolver_native, pmc_profiler, flame_graph_profiler   all REPORT, all guarded
STRICT_GUARDED_LIVE_TARGETS = 0
```

The STRICT guard on `RawrXD-Crypto` still fires and is still recorded in the
manifest — it is a correct fuse for whenever that block *is* enabled. It is not
currently load-bearing. Calling it the first bleeding artery was wrong: it was a
declared target, not a built one. That is precisely the confusion the two-phase
split exists to remove, and it took the phase-2 join to see it.

## Architecture

```text
PHASE 1  cmake/guard_aware_empty_tu_census.cmake   (end of configure)
         PRODUCER ONLY. Emits guard_manifest.tsv + textual_leak_declarations.tsv.
         Classifies nothing. Cannot report PASS or FAIL.
         Guards populate RAWRXD_GUARDED_EMPTY_TU as they fire, so the manifest is
         the guards reporting on themselves, not the census re-reading CMake text.

PHASE 2  tools/guard_aware_empty_tu_certify.ps1     (post-generation)
         Joins the manifest against `cmake --build <dir> --target help`.
         GENERATED_TARGET_AUTHORITY = the generated build system.
```

Phase 1 is deliberately incapable of a verdict. Generated-target state is not
readable during configure on this generator (`GLOBAL TARGETS`=0,
`BUILDSYSTEM_TARGETS`=0, measured), and a phase that cannot see targets will
classify everything as absent and report 0 defects.

## Fail-closed rules, implemented

```ini
GENERATED_TARGET_SOURCE_READABLE = 0            -> NOT_ESTABLISHED   (exit 2)
TEXTUAL_DECLARATIONS > 0 AND TARGETS_TOTAL = 0  -> NOT_ESTABLISHED
JOIN_INPUT_MISSING > 0                           -> NOT_ESTABLISHED
DECLARATIONS_CLASSIFIED != DECLARATIONS          -> NOT_ESTABLISHED
UNGUARDED_LIVE_FALSE_GREENS > 0                  -> FAIL              (exit 1)
otherwise                                         -> PASS              (exit 0)
```

`0 observed targets, 0 observed defects, therefore PASS` is unreachable: the first
rule fires on an empty target list before any classification happens.

Observed in practice — the first run returned `NOT_ESTABLISHED` because
`JOIN_COMPLETE` was defined as "every declaration exists", which wrongly treated
`NO_TARGET_CREATED` as incomplete. Corrected to "every declaration is classified"
(`NO_TARGET_CREATED` is a legitimate outcome). The certifier refused to pass until
that was fixed, which is the behaviour it is for.

## D7 structural invariant

Two edits once hit the wrong one of two legitimate `RAWRXD_RECORD_EMPTY_SOURCES`
regions. Asserted on every certification so that cannot recur silently:

```ini
D7_RECORDED_EMPTY_READS   = 1   get_property(_recorded GLOBAL ...)
D7_REGISTRY_UNION_WRITES  = 1
D7_REGISTRY_FILE_WRITES   = 1
D7_SEEDED_FROM_REGISTER   = 1   list(APPEND _recorded ${RAWRXD_KNOWN_EMPTY_SOURCES})
D7_GUARD_FN_DEFS          = 1   function(rawrxd_require_implemented_sources)
D7_GUARD_CALL_SITES       = 4   (informational; expected to grow)
```

A duplicate is not a CMake error — only a silent behaviour change. Now it fails the
certification.

## How to run

```powershell
cmake -S rawrxd -B <dir> -G Ninja -DRAWRXD_ALLOW_EMPTY_TU_TARGETS=ON
powershell -File rawrxd/tools/guard_aware_empty_tu_certify.ps1 -BuildDir <dir>
# exit 0 PASS, 1 FAIL, 2 NOT_ESTABLISHED
```

Machine-readable receipt:
`audit/RAWRXD_GUARD_AWARE_EMPTY_TU_CENSUS_001/phase2/PHASE2_RECEIPT.txt`

## Ledger

```ini
EMPTY_TU_GUARD_FAMILY      = CONTAINED
LIVE_FALSE_GREEN_TARGETS   = 3/3 GUARDED   (was reported 4)
GUARD_AWARE_CENSUS         = CLOSED_PASS
CURRENT_CENSUS_VERDICT     = PASS          non-vacuous, 347 targets observed
RAWXD_CRYPTO_EMPTY_TU      = OPEN          not a target by default; no false green
D7_STRUCTURAL_INVARIANT    = HOLDS
```