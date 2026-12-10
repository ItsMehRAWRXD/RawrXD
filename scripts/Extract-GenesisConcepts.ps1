#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Extract Genesis concepts from the Digestion Engine's knowledge_base.json.

.DESCRIPTION
    Reads F:\rawrxd\data\knowledge_base.json (produced by source_digester.ps1)
    and writes a simple TXT concept list for Genesis sparse indexing:

        <concept name>|<synopsis>

    One line per concept. Function names and class names become Genesis
    concept keys; their synopses become the payload. This avoids JSON
    parsing inside MASM while preserving the sparse-offset contract.

    Output: F:\rawrxd\data\genesis_concepts.txt

.PARAMETER InputPath
    Path to knowledge_base.json (default: F:\rawrxd\data\knowledge_base.json)

.PARAMETER OutputPath
    Path to genesis_concepts.txt (default: F:\rawrxd\data\genesis_concepts.txt)

.EXAMPLE
    .\Extract-GenesisConcepts.ps1

.EXAMPLE
    .\Extract-GenesisConcepts.ps1 -InputPath .\data\knowledge_base.json -OutputPath .\data\genesis_concepts.txt
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$false)]
    [string]$InputPath = "F:\rawrxd\data\knowledge_base.json",

    [Parameter(Mandatory=$false)]
    [string]$OutputPath = "F:\rawrxd\data\genesis_concepts.txt"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not (Test-Path $InputPath)) {
    Write-Error "Input file not found: $InputPath"
    exit 1
}

Write-Host "Reading $InputPath ..." -ForegroundColor Cyan
$json = Get-Content $InputPath -Raw | ConvertFrom-Json -Depth 20

$concepts = @{}

# --- Extract functions as concepts -------------------------------------------
if ($json.PSObject.Properties.Name -contains 'Functions') {
    $funcs = $json.Functions
    foreach ($funcName in $funcs.PSObject.Properties.Name) {
        $func = $funcs.$funcName
        $synopsis = if ($func.PSObject.Properties.Name -contains 'Synopsis') { $func.Synopsis } else { "" }
        # Normalize: trim, collapse whitespace
        $synopsis = ($synopsis -replace '\s+', ' ').Trim()
        $concepts[$funcName] = $synopsis
    }
    Write-Host "  Functions extracted: $($funcs.PSObject.Properties.Name.Count)" -ForegroundColor Gray
}

# --- Extract classes as concepts ---------------------------------------------
if ($json.PSObject.Properties.Name -contains 'Classes') {
    $classes = $json.Classes
    foreach ($className in $classes.PSObject.Properties.Name) {
        $cls = $classes.$className
        $synopsis = if ($cls.PSObject.Properties.Name -contains 'Synopsis') { $cls.Synopsis } else { "" }
        $synopsis = ($synopsis -replace '\s+', ' ').Trim()
        # Prefix class names to avoid collision with function names
        $concepts["CLASS::$className"] = $synopsis
    }
    Write-Host "  Classes extracted: $($classes.PSObject.Properties.Name.Count)" -ForegroundColor Gray
}

# --- Write concept list ------------------------------------------------------
$outDir = Split-Path $OutputPath -Parent
if (-not (Test-Path $outDir)) {
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null
}

$count = 0
$sb = [System.Text.StringBuilder]::new()
foreach ($name in $concepts.Keys) {
    $syn = $concepts[$name]
    # Escape pipe characters in synopsis (pipe is our delimiter)
    $syn = $syn -replace '\|', ' '
    # Skip empty names or synopses that are just whitespace
    if ($name -and $name.Length -gt 0) {
        $sb.AppendLine("$name|$syn") | Out-Null
        $count++
    }
}

$sb.ToString() | Set-Content $OutputPath -Encoding UTF8

$sizeMB = [Math]::Round((Get-Item $OutputPath).Length / 1MB, 2)
Write-Host "`n=== EXTRACTION COMPLETE ===" -ForegroundColor Green
Write-Host "  Concepts written: $count" -ForegroundColor Gray
Write-Host "  Output: $OutputPath" -ForegroundColor Gray
Write-Host "  Size: $sizeMB MB" -ForegroundColor Gray
