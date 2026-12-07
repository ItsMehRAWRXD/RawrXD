#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$BuildDir = (Join-Path $PSScriptRoot 'build'),
    [ValidateSet('Debug','Release','RelWithDebInfo','MinSizeRel')][string]$Configuration = 'Release',
    [switch]$ResolveOnly,
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$Passthrough
)
$ErrorActionPreference = 'Stop'
$startup = Join-Path $PSScriptRoot 'STARTUP.ps1'
if (-not (Test-Path -LiteralPath $startup -PathType Leaf)) {
    [Console]::Error.WriteLine('RawrXD native launcher is missing STARTUP.ps1')
    exit 2
}
# A default BuildDir is a preference, not an explicit isolation request.
# Passing the wrapper's default unconditionally to STARTUP disabled the
# original build_native/build_ide/build_crashfix_verify fallback.
if ($PSBoundParameters.ContainsKey('BuildDir')) {
    & $startup -Mode ide -BuildDir $BuildDir -Configuration $Configuration `
        -ResolveOnly:$ResolveOnly -Arguments $Passthrough
} else {
    & $startup -Mode ide -Configuration $Configuration `
        -ResolveOnly:$ResolveOnly -Arguments $Passthrough
}
if ($null -eq $LASTEXITCODE) { exit 0 }
exit [int]$LASTEXITCODE
