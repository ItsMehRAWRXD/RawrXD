# RAWRXD_SOURCE_DROP_HYGIENE_001 — source-drop hygiene gate

A source drop that carries an undeclared executable, or whose manifest and
contents disagree in either direction, is rejected. This exists because
`deep2_deterministic_full_hardened.zip` (v1) shipped a 44,136-byte **Linux
x86-64 ELF binary** named `tests` with no extension inside a Windows source drop,
and listed it in its own `MANIFEST.sha256.json` as though it were a source file.

A manifest keyed only on the archive's own contents cannot detect that. It is the
archive describing itself. The gate therefore treats the manifest as a *claim*
and `expected_sources` as an *allowlist*, which is the specific check whose
absence let the ELF through.

```text
GATE                            = rawrxd/tools/source_drop_hygiene.ps1
UNDECLARED_EXECUTABLE_IN_SOURCE_DROP = 0
MANIFEST_FILE_NOT_IN_EXPECTED_ALLOWLIST = 0
EXPECTED_SOURCE_MISSING         = 0
DETECTION                       = ELF (7f 45 4c 46), PE/MZ (4d 5a),
                                  Mach-O 32/64/fat, both endiannesses
ESCAPE_HATCH                    = -DeclaredFixture, or manifest declared_fixtures[]
READS                           = first 4 bytes per entry; nothing is extracted
VERDICT                         = PASS (exit 0) / FAIL (exit 1)
```

Classification: ELF / PE / Mach-O by magic bytes only. A shell script or a
`.py` carrying a shebang is not detected — this gate covers *compiled* binary
contamination, which is the observed defect class, not arbitrary executability.

## 1. Measured against all ten source drops in the intake folder

| drop | verdict | undeclared | not-in-allowlist | missing |
|---|---|---|---|---|
| `deep2_deterministic_full_hardened.zip` (v1) | **FAIL** | **1** (`tests [ELF]`) | 0 | 0 |
| `deep2_deterministic_full_hardened_v2.zip` | PASS | 0 | 0 | 0 |
| `deep2_deterministic_full.zip` | PASS | 0 | 0 | 0 |
| `deep2_deterministic_drop.zip` | PASS | 0 | 0 | 0 |
| `decoda_deep2_complete_drop_v3.zip` | PASS | 0 | 0 | 0 |
| `decoda_deep2_complete_drop_v2.zip` | PASS | 0 | 0 | 0 |
| `decoda_deep2_complete_drop.zip` | PASS | 0 | 0 | 0 |
| `decoda_source_drop.zip` | PASS | 0 | 0 | 0 |
| `decoda_fight_v4_source.zip` | PASS | 0 | 0 | 0 |
| `decoda_beacon_v6_source.zip` | PASS | 0 | 0 | 0 |

```text
DROPS_SCANNED            = 10
FAILS                    = 1  (exactly the known-contaminated v1)
FALSE_FAILURES_ON_CLEAN  = 0
ELF_DETECTED             = 1  (tests, 44136 bytes, 0x7f454c46 class)
```

Note that v2's pass is not only "the ELF was deleted". v2 replaced the flat
manifest with a 9-entry `expected_sources` array, so
`ALLOWLIST_SOURCE=MANIFEST_EXPECTED_SOURCES` for v2 and
`ALLOWLIST_SOURCE=NONE_MANIFEST_IS_NOT_AN_ALLOWLIST` for v1. The allowlist check
is a genuinely independent constraint in v2 and is inert in v1 — which is
precisely the v1 condition that let the ELF be legitimised.

## 2. Falsification — the gate was made to disagree with itself

Six probe archives were constructed with hand-written magic bytes and run through
the gate. All six behaved as required, and one of them found a real defect in the
gate itself.

| case | construction | required | observed |
|---|---|---|---|
| F1 | ELF present, not declared | FAIL | FAIL |
| F2 | ELF present, declared via `-DeclaredFixture` | PASS | PASS |
| F3 | PE/MZ present, not declared | FAIL | FAIL |
| F4 | allowlist names an absent file | FAIL | FAIL |
| F5 | archive holds a file outside the allowlist | FAIL | FAIL |
| F6 | clean archive, allowlist exact | PASS | PASS |

```text
FALSIFICATIONS_ATTEMPTED = 6   AS_EXPECTED = 6   MISMATCHES = 0
```

F2 is the positive control that matters most: without it, F1's FAIL could be
satisfied by a gate that rejects every binary unconditionally, which would be a
broken gate rather than a strict one.

### Two defects found in the gate by the falsification run

Both were found by the probes, not by reading the code.

**H1 — the escape hatch could never bind.** F2 returned `FAIL` with
`DECLARED_FIXTURES=NONE` while `fixture.bin` had been passed explicitly:

```powershell
[string[]]$DeclaredFixture = @()
...
$declaredFixture = New-Object System.Collections.Generic.List[string]   # overwrites it
foreach ($f in $DeclaredFixture) { $declaredFixture.Add($f) }          # iterates itself: empty
```

PowerShell variable names are case-insensitive, so the local `$declaredFixture`
and the parameter `$DeclaredFixture` are the *same variable*. The assignment
silently discarded the caller's argument and the list then iterated itself while
being populated. Renamed to `$fixtureSet`. This defect would have shipped a gate
whose only escape hatch was dead, which in practice means "no legitimate binary
fixture can ever pass" — a gate that trains its readers to disable it.

**H2 — Mach-O detection was host-endianness dependent.** The first version used
`[System.Buffers.Binary.BinaryPrimitives]`, which does not exist on Windows
PowerShell 5.1 (`TypeNotFound`), so the whole script aborted before printing any
verdict on the target interpreter for this repository. Replaced with explicit
byte arithmetic, which additionally makes the result independent of host
endianness — a gate that reads a Mach-O header differently on a different machine
has a machine-dependent verdict.

A third, cosmetic issue: the report block used `Write-Output "X=" + $(if …)`,
which emits the `+` on its own line under 5.1. Corrected to precomputed
variables. Observed because the field values printed as
`ALLOWLIST_SOURCE=\n+\nNONE_…`, which is exactly the sort of thing that gets
misread as a real value later.

## 3. Not wired into CMake

Deliberate, and the same reasoning as `operator_system_invariant_probe`: this
script is not in any CMake target and not in ctest. Registering it would require
touching contested CMake ownership, and a test reachable from no target certifies
nothing about the product. Run it directly:

```powershell
pwsh -File rawrxd/tools/source_drop_hygiene.ps1 -Zip <drop.zip>
# or, for a drop that legitimately ships a reference binary:
pwsh -File rawrxd/tools/source_drop_hygiene.ps1 -Zip <drop.zip> -DeclaredFixture expected.bin
```

## 4. Standing rule this gate now encodes

```ini
UNDECLARED_EXECUTABLE_IN_SOURCE_DROP > 0  => FAIL
MANIFEST_FILE_NOT_IN_EXPECTED_ALLOWLIST   => FAIL
EXPECTED_SOURCE_MISSING                   => FAIL

MANIFEST_IS_AN_ALLOWLIST = false
MANIFEST_IS_A_CLAIM_ONLY = true  (absent expected_sources)
```

The v1 ELF finding is therefore no longer a one-off cleanup. It is a rule with a
gate, six falsification cases, and a measured 10-drop census behind it.
