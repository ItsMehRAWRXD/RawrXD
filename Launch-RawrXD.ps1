#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$BuildDir = (Join-Path $PSScriptRoot 'build'),
    [ValidateSet('Debug','Release','RelWithDebInfo','MinSizeRel')][string]$Configuration = 'Release',
    [switch]$ResolveOnly,
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$Passthrough
)
$ErrorActionPreference = 'Stop'
# Use the same executable discovery and exit contract as the restored STARTUP entry.
& (Join-Path $PSScriptRoot 'STARTUP.ps1') -Mode ide -BuildDir $BuildDir -Configuration $Configuration -ResolveOnly:$ResolveOnly -Arguments $Passthrough
exit $LASTEXITCODE
