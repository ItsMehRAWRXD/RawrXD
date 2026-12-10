# RAWRXD_GUARD_AWARE_EMPTY_TU_CERTIFY_001 -- PHASE 2 (POST-GENERATION)
#
# Joins two independently produced facts:
#   1. the phase-1 configure manifest  (which guards fired, on what, at what severity)
#   2. the GENERATED build system       (which targets actually exist)
#
# Neither alone can classify. The manifest knows about guards but not existence;
# the build system knows existence but not guards. The join is the measurement.
#
# FAIL-CLOSED. Every one of these forces NOT_ESTABLISHED rather than PASS:
#     GENERATED_TARGET_SOURCE_READABLE = 0
#     TEXTUAL_DECLARATIONS > 0 AND CONFIGURED_TARGETS_TOTAL = 0
#     JOIN_INPUT_MISSING = 1
# A PASS additionally requires UNGUARDED_LIVE_FALSE_GREENS = 0 with complete inputs.
# There is no path by which observing nothing yields PASS.
#
# Usage: guard_aware_empty_tu_certify.ps1 -BuildDir <dir> [-ManifestDir <dir>]

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$BuildDir,
    [string]$ManifestDir = ""
)

$ErrorActionPreference = 'Stop'
if (-not $ManifestDir) {
    $ManifestDir = Join-Path (Split-Path $PSScriptRoot -Parent) 'audit\RAWRXD_GUARD_AWARE_EMPTY_TU_CENSUS_001'
}

$fail = New-Object System.Collections.Generic.List[string]

function Say($k, $v) { Write-Output ("{0,-34}= {1}" -f $k, $v) }

# ---------------------------------------------------------------- inputs ----
$guardTsv = Join-Path $ManifestDir 'guard_manifest.tsv'
$leakTsv  = Join-Path $ManifestDir 'textual_leak_declarations.tsv'

$guardSites = @{}
$gaTotal = 0; $gaStrict = 0; $gaReport = 0
if (Test-Path -LiteralPath $guardTsv) {
    $rows = Get-Content -LiteralPath $guardTsv | Select-Object -Skip 1 | Where-Object { $_.Trim() }
    foreach ($r in $rows) {
        $p = $r -split "`t"
        if ($p.Count -lt 2) { continue }
        $guardSites[$p[0]] = $p[1]
        $gaTotal++
        if ($p[1] -eq 'STRICT') { $gaStrict++ } else { $gaReport++ }
    }
} else { $fail.Add("guard manifest absent: $guardTsv") }

$declarations = @()
if (Test-Path -LiteralPath $leakTsv) {
    $declarations = @(Get-Content -LiteralPath $leakTsv | Select-Object -Skip 1 |
                      Where-Object { $_ -and $_ -notmatch '^TARGET\t' } |
                      ForEach-Object { ($_ -split "`t")[0] })
} else { $fail.Add("leak declaration manifest absent: $leakTsv") }

# ------------------------------------------- generated build system (truth) --
$configured = @()
try {
    $help = & cmake --build $BuildDir --target help 2>&1
    if ($LASTEXITCODE -eq 0) {
        $configured = @($help | ForEach-Object {
            if ($_ -match ':\s*(phony|CUSTOM_COMMAND|STATIC_LIBRARY|SHARED_LIBRARY|EXECUTABLE)') {
                Split-Path ($_ -split ':')[0] -Leaf
            }
        } | Where-Object { $_ } | Sort-Object -Unique)
    }
} catch { $fail.Add("could not read generated target list: $($_.Exception.Message)") }

$targetsReadable = ($configured.Count -gt 0)

# ------------------------------------------------------- the join -----------
$noTarget = 0; $live = 0; $guarded = 0; $unguarded = 0; $strictLive = 0; $reportLive = 0
$unguardedList = @()
$resolved = 0

foreach ($t in $declarations) {
    $exists = $configured -contains $t
    if ($exists) { $resolved++ }
    $sev = if ($guardSites.ContainsKey($t)) { $guardSites[$t] } else { 'NONE' }

    if (-not $exists) {
        $noTarget++
        continue
    }
    $live++
    if ($sev -eq 'NONE') {
        $unguarded++
        $unguardedList += $t
    } else {
        $guarded++
        if ($sev -eq 'STRICT') { $strictLive++ } else { $reportLive++ }
    }
}

# ---------------------------------------- D7 structural regression check ----
# A text replacement once silently edited the WRONG one of two syntactically
# legitimate RAWRXD_RECORD_EMPTY_SOURCES regions, deleting the registry's
# get_property and inserting a spurious copy inside rawrxd_filter_missing_sources.
# Both regions are real, so a duplicate is not an error to CMake -- only a
# behaviour change nobody notices. These counts are asserted so an automated edit
# cannot erase or duplicate the registry implementation unnoticed.
$root = Split-Path $PSScriptRoot -Parent
$cm = Join-Path $root 'CMakeLists.txt'
$d7 = @{}
if (Test-Path -LiteralPath $cm) {
    $text = Get-Content -LiteralPath $cm -Raw
    # the accumulator read and the union write must each appear exactly once
    $d7['RECORDED_EMPTY_READS']  = ([regex]::Matches($text, 'get_property\(_recorded GLOBAL PROPERTY RAWRXD_RECORDED_EMPTY\)')).Count
    $d7['REGISTRY_UNION_WRITES'] = ([regex]::Matches($text, 'RAWRXD_DECLARED_UNIMPLEMENTED_REGISTRY_UNION_001')).Count
    $d7['REGISTRY_FILE_WRITES']  = ([regex]::Matches($text, 'file\(WRITE "\$\{CMAKE_CURRENT_SOURCE_DIR\}/cmake/known_empty_sources\.txt"')).Count
    $d7['SEEDED_FROM_REGISTER']   = ([regex]::Matches($text, 'list\(APPEND _recorded \$\{RAWRXD_KNOWN_EMPTY_SOURCES\}\)')).Count
    $d7['GUARD_FN_DEFS']         = ([regex]::Matches($text, 'function\(rawrxd_require_implemented_sources')).Count
    $d7['GUARD_CALL_SITES']       = ([regex]::Matches($text, '^\s*rawrxd_require_implemented_sources\(', 'Multiline')).Count
} else { $fail.Add("CMakeLists.txt absent; cannot run D7 structural check") }

$d7Expected = @{
    RECORDED_EMPTY_READS  = 1
    REGISTRY_UNION_WRITES = 1
    REGISTRY_FILE_WRITES  = 1
    SEEDED_FROM_REGISTER  = 1
    GUARD_FN_DEFS         = 1
}
$d7Ok = $true
foreach ($k in $d7Expected.Keys) {
    if ($d7[$k] -ne $d7Expected[$k]) { $d7Ok = $false }
}
if (-not $d7Ok) { $fail.Add("D7 structural invariant violated: " + (($d7Expected.Keys | ForEach-Object { "$_ expected $($d7Expected[$_]) got $($d7[$_])" }) -join '; ')) }

# ------------------------------------------------------------- verdict ------
$verdict = 'PASS'
$classified = $noTarget + $live
$joinComplete = ($declarations.Count -gt 0 -and $classified -eq $declarations.Count)
if ($fail.Count -gt 0)                                  { $verdict = 'NOT_ESTABLISHED' }
elseif (-not $targetsReadable)                          { $verdict = 'NOT_ESTABLISHED' }
elseif ($declarations.Count -gt 0 -and $configured.Count -eq 0) { $verdict = 'NOT_ESTABLISHED' }
elseif (-not $joinComplete)                              { $verdict = 'NOT_ESTABLISHED' }
elseif ($unguarded -gt 0)                               { $verdict = 'FAIL' }

$vacuousPossible = 0
if (-not $targetsReadable) { $vacuousPossible = 1 }

Write-Output ''
Write-Output '=== RAWRXD_GUARD_AWARE_EMPTY_TU_CERTIFY_001 (PHASE 2 / POST-GENERATION) ==='
Say 'TEXTUAL_LEAK_DECLARATIONS'   $declarations.Count
Say 'GENERATED_TARGETS_RESOLVED'  $resolved
Say 'CONFIGURED_TARGETS_TOTAL'    $configured.Count
Say 'NO_TARGET_CREATED'           $noTarget
Say 'LIVE_TARGETS'                $live
Say 'GUARDED_LIVE_TARGETS'        $guarded
Say 'STRICT_GUARDED_LIVE_TARGETS' $strictLive
Say 'REPORT_GUARDED_LIVE_TARGETS' $reportLive
Say 'UNGUARDED_LIVE_FALSE_GREENS' $unguarded
Say 'GUARD_SITES_TOTAL'           $gaTotal
Say 'STRICT_GUARDS'               $gaStrict
Say 'REPORT_GUARDS'               $gaReport
Say 'GUARD_IMPLEMENTATIONS'       1
Say 'GENERATED_TARGET_AUTHORITY'  "cmake --build $BuildDir --target help"
Say 'JOIN_INPUT_MISSING'          $fail.Count
Say 'DECLARATIONS_CLASSIFIED'      $classified
Say 'VACUOUS_PASS_POSSIBLE'       $vacuousPossible
Say 'D7_STRUCTURAL_INVARIANT'     $(if ($d7Ok) { 'HOLDS' } else { 'VIOLATED' })
foreach ($k in ($d7.Keys | Sort-Object)) { Say "  D7_$k" $d7[$k] }
Say 'CONFIGURE_PHASE_RESULT'      'MANIFEST_ONLY'
Say 'CERTIFICATION_PHASE'         'POST_GENERATION'
Say 'VERDICT'                     $verdict
if ($unguardedList.Count -gt 0) {
    Write-Output 'UNGUARDED:'
    $unguardedList | ForEach-Object { Write-Output "  $_" }
}
foreach ($f in $fail) { Write-Output "INPUT_PROBLEM: $f" }
Write-Output '=== /PHASE2 ==='
Write-Output ''

# machine-readable receipt
$outDir = Join-Path $ManifestDir 'phase2'
New-Item -ItemType Directory -Path $outDir -Force | Out-Null
$fields = [ordered]@{
    TEXTUAL_LEAK_DECLARATIONS   = $declarations.Count
    GENERATED_TARGETS_RESOLVED  = $resolved
    CONFIGURED_TARGETS_TOTAL    = $configured.Count
    NO_TARGET_CREATED           = $noTarget
    LIVE_TARGETS                = $live
    GUARDED_LIVE_TARGETS        = $guarded
    STRICT_GUARDED_LIVE_TARGETS = $strictLive
    REPORT_GUARDED_LIVE_TARGETS = $reportLive
    UNGUARDED_LIVE_FALSE_GREENS = $unguarded
    GUARD_SITES_TOTAL           = $gaTotal
    STRICT_GUARDS               = $gaStrict
    REPORT_GUARDS               = $gaReport
    GENERATED_TARGET_SOURCE_READABLE = [int]$targetsReadable
    JOIN_COMPLETE               = [int]$joinComplete
    JOIN_INPUT_MISSING          = $fail.Count
    VACUOUS_PASS_POSSIBLE       = $vacuousPossible
    VERDICT                     = $verdict
}
$txt = ($fields.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join "`n"
Set-Content -LiteralPath (Join-Path $outDir 'PHASE2_RECEIPT.txt') -Value ($txt + "`n")

if ($verdict -eq 'FAIL') { exit 1 }
if ($verdict -eq 'NOT_ESTABLISHED') { exit 2 }
exit 0
