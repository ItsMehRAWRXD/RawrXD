# Source-drop hygiene gate — post-fix falsification receipt

Follows the requirement that the repair of the dead `$DeclaredFixture` route be
itself certified, rather than assumed correct because the falsification suite
happened to go green afterwards. Nine cases were re-run against the repaired
gate.

```text
GATE                            = rawrxd/tools/source_drop_hygiene.ps1
CASES                           = 9
AS_EXPECTED                     = 9
MISMATCHES                      = 0
REAL_DROPS_REGRESSION           = 10 of 10 verdicts identical to the pre-fix run
FALSIFICATION_DISCOVERED_DEFECTS= 3  (one found before the fix, two after)
```

## 1. Nine-case falsification, post-repair

| case | construction | required | observed | fixtures seen | verdict |
|---|---|---|---|---|---|
| F1 | ELF, undeclared | FAIL | FAIL | NONE | OK |
| **F2** | **ELF, declared via `-DeclaredFixture`** | **PASS** | **PASS** | **`fixture.bin`** | **OK** |
| F3 | PE/MZ, undeclared | FAIL | FAIL | NONE | OK |
| F4 | allowlist names an absent file | FAIL | FAIL | NONE | OK |
| F5 | file present but outside allowlist | FAIL | FAIL | NONE | OK |
| F6 | clean, allowlist exact | PASS | PASS | NONE | OK |
| F7 | Mach-O, undeclared | FAIL | FAIL | NONE | OK |
| F8 | ELF declared in the manifest's `declared_fixtures` | PASS | PASS | `ref.bin` | OK |
| F9 | two ELFs, only one declared | FAIL | FAIL | `fixture.bin` | OK |

**F2 is the case that matters for this receipt.** It is the direct
post-repair certification of the escape hatch that was previously dead:

```text
F2 -DeclaredFixture fixture.bin  ->  DECLARED_FIXTURES=fixture.bin
                                   UNDECLARED_EXECUTABLE_IN_SOURCE_DROP=0
                                   VERDICT=PASS
```

Before the repair, F2 returned `FAIL` with `DECLARED_FIXTURES=NONE` despite
`fixture.bin` being passed explicitly. The parameter now reaches the classifier.

F9 is the negative control for F2 and F8: declaring `fixture.bin` exempts *that
entry only*. The second undeclared ELF still fails the drop
(`UNDECLARED=1`). Without F9 a gate that declared one binary and silently
whitelisted the whole archive would pass both F2 and F8.

## 2. Two further dead detection paths found by the post-fix run

Both were found by the *expanded* suite, not by reading the code. Both were
silent — the gate returned a confident `PASS` while a detection path was inert.

### H3 — Mach-O detection was silently dead in every version

Case F7 (`CF FA ED FE`, a 64-bit Mach-O header) returned `PASS` with
`UNDECLARED=0`. Root cause, reproduced in isolation:

```powershell
PS> ([byte]0xFE -shl 24)
0
PS> (0xFE -shl 24)
-33554432
PS> ([byte]0xFE -shl 24).GetType().Name
Byte
PS> (0xFE -shl 24).GetType().Name
Int32
```

`$head` is typed `[byte[]]`. In Windows PowerShell 5.1 a `[byte]` shifted left
stays a `[byte]` and the shift overflows out of the type, so **every high byte was
discarded**. `le32` for `CF FA ED FE` computed to `0x000000CF` (207), not
`0xFEEDFACF`. No 32-bit magic in the comparison list could ever match, on any
input, in any endianness.

This is the more dangerous of the two earlier defects. The `[BitConverter]`
version failed loudly with `TypeNotFound`; the "fixed" byte-arithmetic version
silently degraded from *aborting* to *always reporting TEXT*. A gate that
converts an abort into a wrong answer is worse than one that crashes, because it
converts a loud failure into a false PASS. Fixed by explicit `[int]` casts on all
four bytes before shifting.

### H4 — a manifest-declared fixture still failed the allowlist check

Case F8 declared `ref.bin` in the manifest's `declared_fixtures` array. The
binary check correctly exempted it (`UNDECLARED=0`), but the allowlist check then
failed the drop with `MANIFEST_FILE_NOT_IN_EXPECTED_ALLOWLIST=1 NOT_IN_ALLOWLIST=ref.bin`.

`expected_sources` is an allowlist of **source** files. A fixture is explicitly
*not* a source, so requiring a declared fixture to appear in `expected_sources`
makes the declaration impossible to honour — the escape hatch exists but is
contradicted by the second rule. A declared fixture is now exempt from both
checks.

## 3. Regression: the ten real drops are unchanged

A repair to a detector must not change its verdicts on real inputs. Every verdict
is byte-identical to the pre-repair run:

| drop | verdict | undeclared |
|---|---|---|
| `deep2_deterministic_full_hardened.zip` (v1) | **FAIL** | 1 (`tests [ELF]`) |
| `deep2_deterministic_full_hardened_v2.zip` | PASS | 0 |
| `deep2_deterministic_full.zip` | PASS | 0 |
| `deep2_deterministic_drop.zip` | PASS | 0 |
| `decoda_deep2_complete_drop_v3.zip` | PASS | 0 |
| `decoda_deep2_complete_drop_v2.zip` | PASS | 0 |
| `decoda_deep2_complete_drop.zip` | PASS | 0 |
| `decoda_source_drop.zip` | PASS | 0 |
| `decoda_fight_v4_source.zip` | PASS | 0 |
| `decoda_beacon_v6_source.zip` | PASS | 0 |

```text
FALSE_FAILURES_ON_CLEAN_DROPS = 0
MISSED_CONTAMINATION         = 0
VERDICT_DELTAS_VS_PRE_FIX    = 0
```

## 4. Standing lesson

Three defects in one detector, and **not one was found by reading it**. All three
were found by constructing inputs whose correct verdict was known in advance and
disagreeing with the gate:

```text
H1  dead escape hatch        -> found by F2 (declared ELF must PASS)
H3  Mach-O detection inert   -> found by F7 (Mach-O must FAIL)
H4  fixture vs allowlist     -> found by F8 (manifest fixture must PASS)
```

H1 and H3 are the same shape and the opposite failure modes: a code path that
could not succeed. H1 could never permit a legitimate binary. H3 could never
report a Mach-O binary. Neither announced itself; both returned a confident
answer. The suite is cheap to run and is the only reason these are known.
