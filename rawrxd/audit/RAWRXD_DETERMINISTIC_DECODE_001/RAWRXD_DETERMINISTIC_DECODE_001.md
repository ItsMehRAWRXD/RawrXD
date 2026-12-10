# RAWRXD_DETERMINISTIC_DECODE_001 — landing record for `_v2`

Authoritative drop: `deep2_deterministic_full_hardened_v2.zip`
(SHA256 `382f4920bc9be0d14cdba7bf17678f27815284e9e5a701aca91f410c18506e09`).

```text
DROP_VERSION               = _v2 (full_hardened)
DROP_HYGIENE_GATE          = PASS   (see RAWRXD_SOURCE_DROP_HYGIENE_001)
V1_REJECTED                = FAIL, undeclared ELF `tests` (44136 bytes)
PRE_LANDING_CONTENT_DIFF   = PASS (no destination collision with landed Decoda tree)
ESCAPED_DESTINATIONS       = 0
REFUSED_OVERWRITE          = 0
LANDED_HASHES_VERIFIED     = 6/6 match MANIFEST expected_sources
MSVC_W4_WX_FP_STRICT       = PASS   (5 units, 0 warnings, 0 errors)
GATE_RAWRXD_DETERMINISTIC_DECODE_001 = PASS  (CHECKS_TOTAL=31 CHECKS_FAILED=0)
PRODUCT_WIRED              = 0
ADOPTED_BY_ANY_DEEP2_PATH  = 0
VERDICT                    = BUILD_CERTIFIED_SOURCE_ONLY
```

## 1. Why `_v2` and not `_v1`

Not only because `_v1` ships a compiled Linux ELF inside a Windows source drop.
`_v2` replaced the flat manifest with an explicit 9-entry `expected_sources`
array, which is the constraint that makes the manifest independent of the archive
it describes. `_v1` cannot detect contamination of its own contents because its
manifest is generated from those contents.

`_v1` and `_v2` also differ in substance — `_v2`'s `tests.cpp` is 7642 bytes
against `_v1`'s 7642 with a different hash from `_full`'s 5049, and `_v1` is the
only revision carrying the stray binary. Measured member-by-member, not inferred
from the filename suffix.

## 2. Pre-landing content diff

The instruction was to compare intended destinations against the freshly landed
Decoda tree before copying anything. Result:

```text
COLLISIONS_WITH_DECODA_TREE = 0
COLLISIONS_WITH_OWNER_TREE = CMakeLists.txt, README.md  (by NAME only)
```

The two name collisions are with files this repository already owns and that the
drop intends to *replace*. Both were deliberately **not** landed: the drop's
`CMakeLists.txt` is a standalone single-project build (`project(
deep2_deterministic_full)`, its own `add_library`, its own `add_test`) and its
`README.md` documents that standalone build. Copying either over
`rawrxd/CMakeLists.txt` would delete the repository's 21,489-line build.

Namespace note, because it looked like a collision and is not: PowerShell
`Select-String` is case-insensitive, so a search for `namespace deep2` appears to
find 183 declarations under `src/deep2`. Those are all `namespace Deep2`. The
drop declares lowercase `namespace deep2`, which in C++ is a **different**
namespace. So there is no ODR or symbol clash with `Deep2Engine` — and equally,
no adoption. `dot_fixed_order`, `argmax_stable`, `fnv1a64_bytes`,
`StaticRowExecutor` and `ExactnessRecord` all measured 0 occurrences anywhere in
`src/` before landing.

## 3. Build and gates, measured locally

```text
cl 19.44 / std:c++17 / W4 / WX / fp:strict / EHsc / O2
  deterministic_decode.cpp            LIB_COMPILE=0
  tests.cpp + dd.obj                  TEST_LINK=0
  example_integration.cpp + dd.obj    EXAMPLE_LINK=0
```

`/fp:strict` is the drop's own MSVC strict-float option and is load-bearing: it
disables reassociation, which is the entire subject of the drop. It was carried
over rather than dropped for build convenience.

```text
SUITE GEMV                 PASS   SUITE RANK_ORDER            PASS
SUITE STATIC_PARALLEL      PASS   SUITE ARGMAX                PASS
SUITE SCHEDULE_SIGNATURE   PASS   SUITE SPECULATIVE_MISMATCH  PASS
SUITE SPECULATIVE_FULL_ACCEPT PASS SUITE WORKSPACE            PASS
SUITE PIPELINE             PASS   SUITE HASH_STABILITY        PASS

CHECKS_TOTAL=31  CHECKS_PASSED=31  CHECKS_FAILED=0
GATE_EXECUTED_CHECKS=1
RAWRXD_DETERMINISTIC_DECODE_001=PASS
EXIT=0
```

`GATE_EXECUTED_CHECKS=1` is worth noting: the suite prints that field explicitly,
which is the drop distinguishing "I ran checks" from "I am a check that ran". The
same care appears in its CTest wiring, which refuses `--no-tests=error` success
being mistaken for a pass.

## 4. Status

This is source landed and build-certified. It is **not** integrated:

```text
rawrxd/CMakeLists.txt includes a deterministic target = 0
Deep2 translation units including deterministic_decode.hpp = 0
Deep2 translation units calling dot_fixed_order / gemv_row_invariant / argmax_stable = 0
PRODUCT_WIRED = 0
```

Its own `INTEGRATION_CHECKLIST.md` (landed at
`audit/RAWRXD_DETERMINISTIC_DECODE_001/`) lists 21 preconditions that must hold
before an optimized backend may be called authoritative, including "no
floating-point atomics on authority reductions", "verifier state clone includes KV
cache position and all recurrent state", and "CPU-vs-GPU comparison only compares
semantically identical checkpoints". Every one is currently unchecked, which is
the correct state for material that is landed but not bound to a decode path.
