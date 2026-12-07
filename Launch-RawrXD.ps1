#requires -Version 5.1
# Compatibility entrypoint: keep executable selection in the canonical STARTUP.ps1.
[CmdletBinding()]
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Passthrough
)
$ErrorActionPreference = 'Stop'
$entry = Join-Path $PSScriptRoot 'STARTUP.ps1'
if (-not (Test-Path -LiteralPath $entry -PathType Leaf)) {
    Write-Error "Missing canonical RawrXD launcher: $entry"
    exit 2
}
& $entry -Mode ide -Arguments $Passthrough
exit [int]$LASTEXITCODE
