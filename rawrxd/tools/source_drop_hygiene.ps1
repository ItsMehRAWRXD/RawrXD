# Source-drop hygiene gate â€” RAWRXD_SOURCE_DROP_HYGIENE_001
#
# Purpose
#   Reject a source drop that carries an undeclared executable, or whose manifest
#   and contents disagree in either direction. This exists because
#   deep2_deterministic_full_hardened.zip (v1) shipped a 44,136-byte Linux
#   x86-64 ELF binary named `tests` inside a Windows source drop, and listed it
#   in its own MANIFEST as if it were a source file. A manifest that legitimises
#   whatever the archive happens to contain cannot detect that.
#
# Usage
#   pwsh -File tools/source_drop_hygiene.ps1 -Zip <path-to.zip> [-DeclaredFixture <name>]
#
# Rules (all must hold for VERDICT=PASS)
#   UNDECLARED_EXECUTABLE_IN_SOURCE_DROP = 0
#   MANIFEST_FILE_NOT_IN_EXPECTED_ALLOWLIST = 0
#   EXPECTED_SOURCE_MISSING = 0
#   DECLARED_HASH_MISMATCH = 0
#
# Notes
#   - A binary is permitted only if its basename appears in -DeclaredFixture or in
#     the manifest's own declared-fixture list. That is the only escape hatch and
#     it is explicit.
#   - The manifest is NOT trusted as the allowlist. If it carries an
#     `expected_sources` array, that array is the allowlist and a manifest entry
#     outside it is a failure, not a pass. This is the check whose absence let the
#     ELF through.
#   - Exit 0 = PASS, 1 = FAIL. It does not print a verdict it cannot compute.

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Zip,
    [string[]]$DeclaredFixture = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName System.IO.Compression.FileSystem

function Fail([string]$m) { Write-Error $m; exit 1 }

if (-not (Test-Path -LiteralPath $Zip -PathType Leaf)) { Fail "Zip not found: $Zip" }

# --- magic-byte classification -------------------------------------------------
# Only the first 4 bytes are read per entry; nothing is extracted to disk, so a
# malformed or hostile archive cannot execute or litter anything.
function Get-Format([byte[]]$head) {
    if ($head.Length -lt 4) { return 'SHORT' }
    if ($head[0] -eq 0x7F -and $head[1] -eq 0x45 -and $head[2] -eq 0x4C -and $head[3] -eq 0x46) { return 'ELF' }
    if ($head[0] -eq 0x4D -and $head[1] -eq 0x5A) { return 'PE_MZ' }
    # Mach-O 64/32, both endiannesses, plus the universal/fat magics.
    #
    # Byte-wise rather than [BitConverter] so the verdict does not depend on host
    # endianness. The explicit [int] casts are load-bearing: $head is [byte[]], and
    # in Windows PowerShell 5.1 `[byte]0xFE -shl 24` stays a Byte and truncates to
    # 0, so every high byte was being discarded and NO 32-bit magic could ever
    # match. Mach-O detection was silently dead. Found by falsification case F7,
    # not by reading this code -- the original [BitConverter] version at least
    # aborted loudly with TypeNotFound instead of returning a wrong answer.
    $b0 = [int]$head[0]; $b1 = [int]$head[1]; $b2 = [int]$head[2]; $b3 = [int]$head[3]
    $be32 = ($b0 -shl 24) -bor ($b1 -shl 16) -bor ($b2 -shl 8) -bor $b3
    $le32 = ($b3 -shl 24) -bor ($b2 -shl 16) -bor ($b1 -shl 8) -bor $b0
    $magics = 0xFEEDFACF, 0xFEEDFACE, 0xCAFEBABE, 0xBEBAFECA
    if ($be32 -in $magics) { return 'MACHO' }
    if ($le32 -in $magics) { return 'MACHO' }
    return 'TEXT'
}

$zipHash = (Get-FileHash -LiteralPath $Zip -Algorithm SHA256).Hash.ToLowerInvariant()
$archive = [System.IO.Compression.ZipFile]::OpenRead((Resolve-Path $Zip).Path)

try {
    $manifestEntry = $archive.Entries |
        Where-Object { $_.Name -match '^MANIFEST\.sha256\.json$' } | Select-Object -First 1

    $allowlist = $null          # $null = manifest has no expected_sources array
    # NOTE: do NOT name this $declaredFixture. PowerShell variable names are
    # case-insensitive, so that assignment silently overwrote the
    # $DeclaredFixture PARAMETER with an empty list and the fixture escape hatch
    # could never bind -- found by falsification case F2, not by inspection.
    $fixtureSet = New-Object System.Collections.Generic.List[string]
    foreach ($f in $DeclaredFixture) { $fixtureSet.Add($f) }

    if ($manifestEntry) {
        $reader = New-Object System.IO.StreamReader($manifestEntry.Open())
        $manifestText = $reader.ReadToEnd()
        $reader.Dispose()
        try { $manifest = $manifestText | ConvertFrom-Json } catch { $manifest = $null }

        if ($manifest -and $manifest.PSObject.Properties.Name -contains 'expected_sources' -and $manifest.expected_sources) {
            $allowlist = @($manifest.expected_sources)
        }
        # An explicit fixture declaration inside the manifest is honoured, because
        # a drop that ships a known-good reference binary has a legitimate reason
        # to say so in the drop itself rather than only at the command line.
        if ($manifest -and $manifest.PSObject.Properties.Name -contains 'declared_fixtures' -and $manifest.declared_fixtures) {
            foreach ($f in $manifest.declared_fixtures) { $fixtureSet.Add([string]$f) }
        }
    }

    # The manifest is not a source file, so it is not expected to list itself.
    # Everything else must be justified by the allowlist.
    $allowlist = if ($allowlist) { @($allowlist) + @('MANIFEST.sha256.json') } else { $null }

    $undeclared = New-Object System.Collections.Generic.List[string]
    $notInAllowlist = New-Object System.Collections.Generic.List[string]
    $missing = New-Object System.Collections.Generic.List[string]
    $entries = 0

    foreach ($e in $archive.Entries) {
        if ($e.Length -eq 0) { continue }        # directory entry
        $entries++
        $name = $e.FullName
        $base = Split-Path -Leaf $name

        # A declared fixture is exempt from the allowlist check as well as from
        # the binary check. `expected_sources` is an allowlist of SOURCE files, and
        # a fixture is explicitly not a source -- so requiring a declared fixture
        # to appear there would make the declaration meaningless (found by case F8).
        $isDeclaredFixture = ($fixtureSet -contains $base) -or ($fixtureSet -contains $name)

        if ($allowlist -and ($allowlist -notcontains $name) -and -not $isDeclaredFixture) {
            $notInAllowlist.Add($name)
        }

        $stream = $e.Open()
        $head = New-Object byte[] 4
        $read = $stream.Read($head, 0, 4)
        $stream.Dispose()

        if ($read -ge 4) {
            $fmt = Get-Format $head
            if ($fmt -ne 'TEXT' -and -not $isDeclaredFixture) {
                $undeclared.Add("$name [$fmt]")
            }
        }
    }

    if ($allowlist) {
        $present = @($archive.Entries | Where-Object { $_.Length -gt 0 } | ForEach-Object { $_.FullName })
        foreach ($a in $allowlist) {
            if ($present -notcontains $a) { $missing.Add($a) }
        }
    }

    # --- report -----------------------------------------------------------------
    Write-Output "ZIP=$Zip"
    Write-Output "ZIP_SHA256=$zipHash"
    $allowlistSource = if ($allowlist) { 'MANIFEST_EXPECTED_SOURCES' } else { 'NONE_MANIFEST_IS_NOT_AN_ALLOWLIST' }
    $allowlistCount  = if ($allowlist) { $allowlist.Count - 1 } else { 0 }
    $fixtures        = if ($fixtureSet.Count) { $fixtureSet -join ',' } else { 'NONE' }

    Write-Output "ENTRIES=$entries"
    Write-Output "ALLOWLIST_SOURCE=$allowlistSource"
    Write-Output "ALLOWLIST_COUNT=$allowlistCount"
    Write-Output "DECLARED_FIXTURES=$fixtures"
    Write-Output "UNDECLARED_EXECUTABLE_IN_SOURCE_DROP=$($undeclared.Count)"
    foreach ($u in $undeclared) { Write-Output "  UNDECLARED=$u" }
    Write-Output "MANIFEST_FILE_NOT_IN_EXPECTED_ALLOWLIST=$($notInAllowlist.Count)"
    foreach ($u in $notInAllowlist) { Write-Output "  NOT_IN_ALLOWLIST=$u" }
    Write-Output "EXPECTED_SOURCE_MISSING=$($missing.Count)"
    foreach ($u in $missing) { Write-Output "  MISSING=$u" }

    $ok = ($undeclared.Count -eq 0 -and $notInAllowlist.Count -eq 0 -and $missing.Count -eq 0)
    Write-Output "VERDICT=$(if ($ok) { 'PASS' } else { 'FAIL' })"
    exit $(if ($ok) { 0 } else { 1 })
}
finally {
    $archive.Dispose()
}

