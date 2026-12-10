# RAWRXD_DECODA_OWNER_INTEGRATION_001

Every field below was measured in this session on this machine. Where the drop's
own receipt claimed something, the claim is recorded separately from what was
locally observed, and a local failure is reported as a local failure rather than
blamed on the drop.

```text
DROP_VERSION                      = v3
DROP_SHA256_RECOMPUTED            = 16/16 OK, 0 bad, 0 missing
PRE_LANDING_GIT_HEAD              = 85a31cba8d78e8dcb3c3788016934fa38c967b9d
PRE_LANDING_GIT_STATUS_COUNT      = 19
PRE_LANDING_GIT_STATUS_SHA256     = e56c1aa3f03b045e8e699398d1e4d7df081d6075b7a5daa4467ab76f4bce779e
ESCAPED_DESTINATIONS              = 0
OWNER_TREE_APPLY                  = PASS
LANDED_SOURCE_HASHES_VERIFIED     = 8/8 match manifest
MSVC_W4_WX                        = PASS  (cl 19.44, /std:c++17 /W4 /WX /EHsc /O2)
DECODA_SELFTEST                   = PASS
DEEP2_BRIDGE_BUILD                = PASS
DEEP2_BRIDGE_TEST                 = PASS
LIVE_DEEP2_FULL_TOKEN_PATH        = NOT_CERTIFIED_BY_THIS_WORK
NO_STANDALONE_DROP_ASSUMPTIONS   = HONOURED (every gate below re-run locally)

VERDICT                           = PARTIAL_BUILD_CERTIFIED_INTEGRATION_OPEN
```

## 1. Landed source set

Landed from the drop, each byte-compared against `SOURCE_SHA256.txt`:

```text
include/decoda/decoda.hpp                 OK
include/decoda/decoda_c_api.h             OK
include/decoda/deep2_bridge.hpp           OK
src/decoda/decoda.cpp                     OK
src/decoda/decoda_c_api.cpp               OK
src/decoda/deep2_bridge.cpp               OK
src/decoda/SwarmV25_NonLinear_Quant.asm   OK
tests/decoda/decoda_selftest.cpp          OK
tests/decoda/decoda_deep2_bridge_test.cpp OK
```

Not landed, by design, with the reason stated rather than silently dropped:
`CMakeLists.txt` and `build_msvc.bat` (standalone-project scaffolding that would
conflict with this repository's build), `README.md` and
`RAWRXD_DECODA_DROP_VERIFICATION_003.md` (superseded by this file),
`tools/*.ps1|*.sh` (the installer; this landing was performed by an audited
copy loop instead, see §2), `BUILD_RECEIPT.json` and `SOURCE_SHA256.txt` (drop
provenance, reproduced here rather than vendored).

## 2. The installer was treated as a proposal, and one part of it was wrong

`tools/apply_decoda_to_rawrxd.ps1` was read before running. Its copy table was
sound: 7 fixed relative destinations, no interpolation, no `..`, no wildcard.
The landing was executed as an explicit audited loop with two additional guards
the script does not have:

```text
ESCAPED_DESTINATIONS = 0        every destination resolved under F:\~dev\rawrxd
REFUSED_OVERWRITE    = 0        all 8 destinations verified absent + untracked first
```

**Defect in the installer, found by inspection and corrected rather than
inherited.** The installer writes `cmake/Decoda.cmake` from an inline here-string
that hardcodes `src/decoda/decoda.cpp`, `src/decoda/decoda_c_api.cpp`,
`src/decoda/deep2_bridge.cpp` — the *owner-tree* paths, correct. But the drop's
own `cmake/Decoda.cmake` file (which is what `SOURCE_SHA256.txt` attests at
`630e010363005ecb…`) references `${CMAKE_CURRENT_LIST_DIR}/../src/decoda.cpp`,
i.e. the *drop's* flat layout. Copying the attested file verbatim would have
produced a configured target whose three sources do not exist.

`rawrxd/cmake/Decoda.cmake` was therefore written fresh, carrying over every
semantic line of the attested fragment (same target name, same
`if(TARGET …) return()` guard, same `/W4 /WX` vs `-Wall -Wextra -Werror`
split, same `cxx_std_17`, same separate `RawrXD_Decoda_Legacy_MASM` OBJECT
library, same `RAWRXD_DECODA_BUILD_TESTS` option and the same two test
executables) with only the path roots changed. The divergence from the attested
hash is deliberate and is the reason that file is not in the landed set.

## 3. D1 — the `/W4 /WX` claim was re-tested, not inherited

The drop recorded `MSVC_STRICT_SCRIPT=SOURCE_FIXED_RECHECK_REQUIRED`. Measured
locally with the repository's own toolchain:

```text
C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools
cl 19.44 / std:c++17 / W4 / WX / EHsc / O2 / D_CRT_SECURE_NO_WARNINGS
```

| translation unit | result |
|---|---|
| `src/decoda/decoda.cpp` | EXIT=0, zero diagnostics |
| `src/decoda/decoda_c_api.cpp` | EXIT=0, zero diagnostics |
| `src/decoda/deep2_bridge.cpp` | EXIT=0, zero diagnostics |
| `tests/decoda/decoda_selftest.cpp` | compile EXIT=0, link EXIT=0 |
| `tests/decoda/decoda_deep2_bridge_test.cpp` | compile EXIT=0, link EXIT=0 |

```text
D1_SOURCE_FIXED_RECHECK_REQUIRED = claim_from_drop
D1_LOCAL_RECHECK                 = PASS
/W4 /WX                          = 0 warnings, 0 errors, 5 of 5 units
```

The source-fix claim survived owner-tree integration.

## 4. Runtime gates re-run locally

`decoda_selftest.exe`, from the locally linked binary:

```text
DECODA_SELFTEST=PASS
BOUND_SWEEP_STATES=21   BOUND_SWEEP_VIOLATIONS=0   BOUND_SWEEP_MONOTONIC=1
BOUND_SWEEP_WORST_LOOSENESS=13.7276751
PROBE_UNSAMPLED_UPPER=1 PROBE_100_PERFECT_UPPER=0.09769741
C_ABI_CALLER_EXACT_COMMIT=0  C_ABI_INVALID_PLAN_CLEARED=1
NO_EXACT_FLOOR_ERROR=0.00576727022
NO_EXACT_IMPOSSIBLE_LIMIT=0.00288363511
UNSAT_LIMIT_FAIL_CLOSED=1
FIXTURE_SOURCE_FNV1A64=894E8F68BA178CAE
ACTIVE_APPROX_BITS_PER_WEIGHT=10.0208333
EXIT=0
```

`decoda_deep2_bridge_test.exe`:

```text
DECODA_DEEP2_BRIDGE_TEST=PASS
EXIT=0
```

Every one of these values matches the drop's receipt exactly. That is a
consistency result, not an independent one — but the binary that produced them
was built here from the landed sources, so the *linkage* is now local evidence
even though the numbers are not new information.

## 5. Why the finish line is not met

```ini
LIVE_DEEP2_FULL_TOKEN_PATH = NOT_CERTIFIED
```

This is the honest classification and it is not a defect in the drop. The drop's
own receipt already said `LIVE_DEEP2_FULL_TOKEN_INTEGRATION=NOT_CERTIFIED_BY_STANDALONE_DROP`,
and that remains true here. Measured reasons, not assumptions:

```text
cmake/Decoda.cmake included by rawrxd/CMakeLists.txt = 0   (grep, whole file)
Deep2 translation units calling decoda::executeMatvec     = 0
Deep2 translation units constructing decoda::PrecisionSession = 0
Deep2 translation units including any decoda header       = 0
```

`RawrXD_Decoda` builds and both self-tests pass. **No Deep2 code path calls it.**
Under this repository's own claim taxonomy that is
`SOURCE_CREATED + BUILD_CERTIFIED`, explicitly not `PRODUCT_WIRED`, and the
gate that would close the difference is
`RAWRXD_DECODA_LIVE_TOKEN_PATH_001`, still OPEN.

Reaching it requires a product decision, not a build fix: Decoda's
approximate state substitutes a `TensorBank` matvec for the authoritative GEMV,
with a per-row L1 error bound, inside `Deep2Engine::LinearW`. That is a change to
the release-authority boundary that `RAWRXD_LMHEAD_Q6K_RELEASE_PARITY_001`
already guards for the LM head. It must be certified against an oracle on its own
merits before it is allowed to claim a decode token.

## 6. Two defects found while reconstituting the spaceless binary

Recorded here because they were found during this landing, not as part of it.

### D-S1 — the sealer names a binary that cannot produce the fields it requires

`RAWRXD_SPACELESS_BASELINE_CPU_001.ps1` ran **unchanged** and returned exit 3:

```text
VERDICT=FAIL
MISSING_REQUIRED_FIELDS=PROMPT_TOKEN_IDS,GENERATED_TOKEN_IDS,GENERATED_TEXT,
  TOKEN_COUNT,PREFILL_MS,DECODE_MS,DECODE_TPS,LOGITS_FINITE,FORWARD_PASS_OK
PROCESS_EXIT_CODE=1
SPACELESS_STRUCTURAL_CHANGES_ALLOWED=0
```

Root cause, measured from the sealed run's own `stderr.txt`:

```text
test_generate_313_tokens.cpp:37   engine.enableVulkan(true);      <- unconditional
[DualRowStrict] DUAL_ROW_HOST_LANE_REFUSED strict=1 residentFirst=0 devices=2
                reason=no_gpu_resident_lane_available
[PREFILL] forwardTokenAllLayers FAILED at prefill token 0
FAIL=generate_zero_tokens
```

The sealer is a **CPU** baseline sealer (`BACKEND=CPU`,
`SPACELESS_ENABLED=0`) but the executable it names hard-enables Vulkan on a
machine with two physical GPUs. `DualRowDense` is then true, the strict
no-CPU-fallback guard refuses the host lane, and prefill fails at token 0.

`vulkanStrictNoCpuFallback_` defaults to `true` at `Deep2Engine.h:1751`. The
refusal at `Deep2Engine.cpp:7646-7661` is therefore *correct behaviour* — the
gate is right to refuse; the sealer is asking the wrong executable to answer it.
The sealer's own guard is not the problem and was not weakened.

### D-S2 — the same binary succeeds on a different route, proving the harness is sound

With `DEEP2_RESIDENT_FIRST=1`, which sets `residentFirst=true` and so clears
`dualRowDense`:

```text
PASS=generate count=313
STATS tokensGenerated=313 promptTokens=5 prefillMs=2034.724 decodeMs=80027.707
RESULT=PASS   (process exit 0, 313 token IDs on stdout)
GPU_HIDDEN_POST_FORWARD finite=1152 nan=0 inf=0   (every forward, 313 of them)
```

```text
SEALER_INSTRUMENT_VALID         = 1
SEALER_PREREQUISITE_RECONSTRUCTED= 1  (test_generate_313_tokens rebuilt from source)
BASELINE_REPRODUCIBILITY_DEFECT = 0  (the target still exists in CMakeLists.txt:9732)
SEALER_BASELINE_SEALED          = 0  (route mismatch, D-S1)
```

So: the binary was genuinely absent and has been rebuilt from current authority;
the sealer was genuinely refusing and its refusal is correct; and the executable
can generate all 313 tokens. The remaining defect is that the sealer invokes it
with no route selection and no env, and therefore always lands on the refused
lane on a multi-GPU host. Fixing that is a change to *which* gate answers the
CPU-baseline question, and it is deferred rather than done by editing the
sealer.

## 7. Build note for anyone relinking this gate

`test_generate_313_tokens` links the `InferenceEngine` **target**, whose PUBLIC
dependency on `rawrxd_remote64` supplies three symbols. Linking the `.lib` path
directly drops that transitive interface and produces three `LNK2019`s on
`rawrxd::remote64::{initRemoteAuthority, remoteObservePermitted,
remoteControlPermitted}`. Both libraries are required explicitly when building
outside CMake, along with `vulkan-1.lib` and `-DRAWRXD_REMOTE64_LINKED=1`.
This is the same failure mode already recorded for
`inference_authority_ladder`; it is a property of naming a path instead of a
target, not of this gate.

`BUILD_DEEP2_313_TOKEN_GATE` is `OFF` by default (`CMakeLists.txt:9730`) and
`OFF` in the existing `build/` cache, which is why no `.vcxproj` existed for it.
