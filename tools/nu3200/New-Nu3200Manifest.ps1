#Requires -Version 7.0
[CmdletBinding()]
param(
    [string[]]$SearchRoots = @("F:\rawrxd", "E:\nu3200_audit"),
    [string]$OutManifest = "E:\nu3200_audit\manifest.jsonl",
    [ValidateRange(1, [int]::MaxValue)] [int]$Alignment = 32
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$rows = [System.Collections.Generic.List[string]]::new()
$seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$index = 0

foreach ($root in $SearchRoots) {
    if (-not (Test-Path -LiteralPath $root -PathType Container)) { continue }
    Get-ChildItem -LiteralPath $root -Recurse -File -Filter "*.gguf" -ErrorAction SilentlyContinue |
        Sort-Object FullName | ForEach-Object {
            $path = $_.FullName
            if (-not $seen.Add($path)) { return }
            $index++
            # Provider assignment is provenance metadata, not proof of runtime use.
            $backend = if ($path -match '\\(rom|pkg|package)\\') { 'PackagePhysicalBackend' }
                       elseif ($path -match '\\(mem|ramdisk)\\') { 'MemoryBackend' }
                       elseif ($path -match '\\acceptance\\nu3200\\') { 'RomPhysicalBackend' }
                       else { 'FileBackend' }
            $obj = [ordered]@{
                schema_version = 1
                shard_id = ('shard_{0:D4}' -f $index)
                backend = $backend
                path = $path
                bytes = [int64]$_.Length
                alignment = $Alignment
                data_offset = $null
                sha256 = $null
                provider_assignment_status = 'PATH_HEURISTIC_ONLY'
            }
            $rows.Add(($obj | ConvertTo-Json -Compress))
        }
}
$dir = Split-Path -Parent $OutManifest
if ($dir) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
Set-Content -LiteralPath $OutManifest -Value $rows -Encoding UTF8
Write-Output ("Wrote {0} entries to {1}" -f $rows.Count, $OutManifest)
