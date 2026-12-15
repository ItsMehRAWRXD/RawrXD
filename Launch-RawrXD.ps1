#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$BuildDir,
    [ValidateSet('Debug','Release','RelWithDebInfo','MinSizeRel')][string]$Configuration = 'Release',
    [switch]$ResolveOnly,
    [Parameter(ValueFromRemainingArguments=$true)][string[]]$Passthrough
)
$ErrorActionPreference = 'Stop'
$launcher = Join-Path $PSScriptRoot 'STARTUP.ps1'
if (-not (Test-Path -LiteralPath $launcher -PathType Leaf)) {
    [Console]::Error.WriteLine("Canonical startup entrypoint missing: $launcher")
    exit 2
}
# Default compatibility launch follows STARTUP's complete native+historical search;
# explicitly supplied BuildDir remains an isolated caller-selected search root.
$options = @{
    Mode = 'ide'
    Configuration = $Configuration
    ResolveOnly = [bool]$ResolveOnly
    Arguments = $Passthrough
}
if ($PSBoundParameters.ContainsKey('BuildDir')) { $options.BuildDir = $BuildDir }
& $launcher @options
exit [int]$LASTEXITCODE
