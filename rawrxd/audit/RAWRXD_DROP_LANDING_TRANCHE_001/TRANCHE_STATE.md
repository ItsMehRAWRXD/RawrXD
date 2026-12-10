# RAWRXD_DROP_LANDING_TRANCHE_001 — tranche state ledger

Written at the instruction "do not commit this batch yet". Every field is a
measured status, and the distinction the whole ledger exists to protect is
`LANDED, BUILD_CERTIFIED` ≠ `INTEGRATED`.

```ini
HEAD                         = b9b1efdb868280f09c62713e16e29d0311ef3736
COMMITTED_THIS_TRANCHE       = 0

DECODA_SOURCE                = LANDED
DECODA_BUILD                 = PASS
DECODA_PRODUCT_WIRED         = 0
DECODA_LIVE_TOKEN_AUTHORITY  = OPEN

DETERMINISTIC_V2_SOURCE      = LANDED
DETERMINISTIC_V2_TESTS       = 31/31
DETERMINISTIC_PRODUCT_WIRED  = 0

CPU_SEALER                   = INVALID_EXECUTABLE_SELECTION
GPU_313_RESIDENT_FIRST       = PASS
STRICT_NO_FALLBACK_GUARD     = PRESERVED

HYGIENE_GATE                 = FIXED_AFTER_FALSIFICATION
HYGIENE_POSTFIX_RECERT       = REQUIRED

FIGHT_V4                     = DEFERRED_CAPABILITY_DIFF
BEACON_V6                    = DEFERRED_CAPABILITY_DIFF
```

## Why `COMMITTED_THIS_TRANCHE = 0` is the correct state, not an omission

Two landed drops are outside product authority, and two defects would make a
commit read as more finished than it is:

```text
DECODA_PRODUCT_WIRED        = 0   0 Deep2 callsites, target not included
DETERMINISTIC_PRODUCT_WIRED = 0   0 Deep2 callsites, lowercase deep2 ns is distinct
CPU_SEALER                  = FAIL the named executable is Vulkan-forcing, not CPU
LINKAGE_DEFECT              = OPEN InferenceEngine.lib linked by path, not by target
```

Committing now would put `BUILD_CERTIFIED` and `PRODUCT_WIRED` in the same
commit message for material where the second is zero. That is the exact collapse
this ledger prevents.

## HEAD moved twice under this tranche

Recorded because a receipt pinned to a HEAD that no longer exists is not a
receipt. Neither move was made by this tranche; both landed changes are recorded
here as observation only, with no attribution to any writer or process.

```text
85a31cba8   at landing time (pre-landing capture)
ffcd15f4d   RAWRXD_REPOSITORY_HYGIENE_001: clean HEAD, no history rewrite
b9b1efdb8   fix(nqb): reader never published tensors; load-failure helper recursed forever
```

All landed files survived both moves and remain untracked:

```text
rawrxd/include/decoda/{decoda.hpp,decoda_c_api.h,deep2_bridge.hpp}
rawrxd/src/decoda/{decoda.cpp,decoda_c_api.cpp,deep2_bridge.cpp,SwarmV25_NonLinear_Quant.asm}
rawrxd/tests/decoda/{decoda_selftest.cpp,decoda_deep2_bridge_test.cpp}
rawrxd/cmake/Decoda.cmake
rawrxd/src/deep2/{deterministic_decode.cpp,deterministic_decode.hpp,deterministic_pipeline.hpp,decode_workspace.hpp}
rawrxd/tests/deep2/deterministic_decode_tests.cpp
rawrxd/tools/deterministic_decode_example.cpp
rawrxd/tools/source_drop_hygiene.ps1
```

Working-tree status count rose from 19 at pre-landing capture to 1973, consistent
with other lanes writing concurrently. No source this tranche authored was
observed changing underneath it.

## Search-behaviour correction — preserved because it prevents a false-conflict audit

```ini
SEARCH_BEHAVIOR             = POWERSHELL_CASE_INSENSITIVE
OBSERVED_SRC_NAMESPACE      = Deep2
DROP_NAMESPACE              = deep2
NAMESPACE_COLLISION         = 0
NAMESPACE_ADOPTION          = 0
```

The `deterministic_decode` drop declares `namespace deep2` (lowercase). A search
of `src/deep2` for `namespace deep2` returns **183** declarations, which reads as
a total namespace collision across the Deep2 engine. It is not.

`Select-String` is case-insensitive by default, so those 183 hits are all
`namespace Deep2`. In C++ `deep2` and `Deep2` are different identifiers. So:

```text
FALSE_COLLISION_REPORTED_BY_DEFAULT_SEARCH = 183
ACTUAL_NAMESPACE_COLLISION                 = 0
ACTUAL_NAMESPACE_ADOPTION                  = 0
```

Both facts matter and they point opposite ways. There is no ODR or symbol clash
with `Deep2Engine`, so the drop is safe to land. There is also no adoption, so
landing it changed nothing that runs. Any future audit that re-runs this search
without `-CaseSensitive` will manufacture a 183-symbol collision that does not
exist, and the correct fix is to the *search*, never to rename either namespace.

Corroborated by symbol census before landing, all measured 0 occurrences in
`src/`: `dot_fixed_order`, `argmax_stable`, `fnv1a64_bytes`, `StaticRowExecutor`,
`ExactnessRecord`.

## Standing gate order after this tranche

```ini
1  close the build-target linkage defect   (link the CMake TARGET, not the path)
2  split the CPU sealer from the GPU binary (give the sealer a CPU-authoritative exe)
3  RAWRXD_DECODA_LIVE_TOKEN_PATH_001 as an F64 oracle comparison
4  ONE narrow reversible LinearW callsite, with route counters
5  certify one complete live token path
6  deterministic _v2 through the same authority boundary
7  hygiene gate post-fix falsification receipt
8  fight_v4 / beacon_v6 capability delta vs v3
```

Steps 3 and 4 are deliberately separate. The oracle comparison decides whether
Decoda may replace an authoritative GEMV at all; the callsite decides *where*.
Reversing them would mean editing the release-authority boundary before the
evidence that permits editing it.

## Definition that step 5 must satisfy

```ini
PRODUCT_WIRED                    = 1
DECODA_CALLSITES_IN_DEEP2        > 0
LIVE_TOKEN_COUNT                 > 0
ROUTE_PROVEN                     = 1
OUTPUT_FINITE                    = 1
ORACLE/PARITY_GATE               = PASS
CPU_FALLBACK_UNEXPECTED          = 0
```

`ROUTE_PROVEN` is not satisfiable by a counter increment. It requires that the
implementation which executed is identified by evidence rather than by intent —
which is the failure this repository has already recorded twice, in
`STRICT_GUARD_5407` (a host lane labelled `ExecutionRoute::VulkanDualRow` while
running on the CPU) and in the dual-row dense path where
`dualRowDenseTokens=20` accompanied `GPU_LAYER_SUBMITS=0`.
