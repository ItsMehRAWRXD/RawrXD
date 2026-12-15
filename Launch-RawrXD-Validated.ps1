#requires -Version 5.1
# Validated native IDE entry: launch the real IDE rather than only starting an
# unrelated hardcoded D: watchdog process.
[CmdletBinding()]
param(
    [switch]$ResolveOnly,
    [switch]$EnableWatchdog,
    [string]$BuildDir,
    [ValidateSet('Debug','Release','RelWithDebInfo','MinSizeRel')]
    [string]$Configuration = 'Release',
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$Arguments
)
$ErrorActionPreference = 'Stop'
$startup = Join-Path $PSScriptRoot 'STARTUP.ps1'
# Forward only explicitly selected build roots: otherwise STARTUP.ps1's
# historical fallback search must remain available.
$startupParameters = @{ Mode = 'ide'; Configuration = $Configuration }
if ($PSBoundParameters.ContainsKey('BuildDir')) {
    $startupParameters.BuildDir = $BuildDir
}
if (-not (Test-Path -LiteralPath $startup -PathType Leaf)) {
    [Console]::Error.WriteLine('Missing STARTUP.ps1 alongside validated launcher')
    exit 2
}
# A ResolveOnly probe must not launch the watchdog or start the IDE.
if ($ResolveOnly) {
    & $startup @startupParameters -ResolveOnly
    if ($null -eq $LASTEXITCODE) { exit 0 }
    exit [int]$LASTEXITCODE
}
if ($EnableWatchdog) {
    $watchdog = Join-Path $PSScriptRoot 'RawrXD-WSOD-Watchdog.ps1'
    if (-not (Test-Path -LiteralPath $watchdog -PathType Leaf)) {
        [Console]::Error.WriteLine('Validated launcher requested a missing local watchdog')
        exit 2
    }
    # The watchdog's own defaults reference a historic D: build. Supply the
    # actually selected GUI binary, and do not pass -StartIDE: this wrapper
    # launches it once below.
    $selectedIde = & $startup @startupParameters -ResolveOnly
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($selectedIde)) {
        [Console]::Error.WriteLine('Validated launcher could not resolve an IDE executable')
        exit 2
    }
    $psExe = Join-Path $PSHOME 'powershell.exe'
    if (-not (Test-Path -LiteralPath $psExe -PathType Leaf)) {
        $psExe = 'powershell.exe'
    }
    Start-Process -FilePath $psExe -ArgumentList @(
        '-NoLogo','-NoProfile','-ExecutionPolicy','Bypass',
        '-File', ('"' + $watchdog + '"'),
        '-BinaryPath', ('"' + [string]$selectedIde + '"'),
        '-AutoHeal',
        '-LogDir', ('"' + (Join-Path $PSScriptRoot 'Logs') + '"')
    ) -WindowStyle Hidden | Out-Null
}
& $startup @startupParameters -Arguments $Arguments
if ($null -eq $LASTEXITCODE) { exit 0 }
exit [int]$LASTEXITCODE
