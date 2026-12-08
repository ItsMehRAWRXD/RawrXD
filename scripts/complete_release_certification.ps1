[CmdletBinding()]
param(
    [string]$Source = (Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)),
    [string]$Build = '',
    [switch]$RunGpu
)

$ErrorActionPreference = 'Stop'
$Source = (Resolve-Path $Source).Path
if ([string]::IsNullOrWhiteSpace($Build)) { $Build = Join-Path $Source 'build' }
$Build = [IO.Path]::GetFullPath($Build)
$StateFile = Join-Path $Build 'cert_state.json'
$CoreLog = Join-Path $Build 'core_certification.log'
$Receipt = Join-Path $Source 'RELEASE_CERTIFICATION_RECEIPT.txt'
New-Item -ItemType Directory -Force -Path $Build | Out-Null

function Read-State {
    if (!(Test-Path $StateFile)) { return @{} }
    $obj = Get-Content $StateFile -Raw | ConvertFrom-Json
    $state = @{}
    foreach ($p in $obj.PSObject.Properties) { $state[$p.Name] = $p.Value }
    return $state
}

$State = Read-State
function Save-State {
    $State | ConvertTo-Json -Depth 6 | Set-Content -Path $StateFile -Encoding UTF8
}
function Gate-Pass([string]$Name, [string]$Detail = 'PASS') {
    $State[$Name] = [ordered]@{ status = $Detail; timestamp = (Get-Date).ToString('o') }
    Save-State
    Write-Host "[GATE PASS] $Name ($Detail)" -ForegroundColor Green
}
function Run-Step([string]$Name, [scriptblock]$Action) {
    if ($State.ContainsKey($Name) -and $State[$Name].status -eq 'PASS') {
        Write-Host "[GATE SKIP] $Name" -ForegroundColor DarkGray
        return
    }
    Write-Host "=== $Name ===" -ForegroundColor Cyan
    & $Action
    if ($LASTEXITCODE -ne 0) { throw "$Name failed with exit code $LASTEXITCODE" }
    Gate-Pass $Name
}
function Invoke-Native([string]$File, [string[]]$Arguments) {
    & $File @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$File failed with exit code $LASTEXITCODE" }
}

Push-Location $Source
try {
    Run-Step 'SourceIntegrity' {
        $required = @('CMakeLists.txt','src/deep2/Deep2Engine.cpp','src/deep2/ReapSelfContainedCodec.hpp')
        foreach ($p in $required) { if (!(Test-Path (Join-Path $Source $p))) { throw "Missing required source: $p" } }
        $State['source_commit'] = (& git rev-parse HEAD).Trim()
        $State['dirty_files'] = @(& git status --short)
        Save-State
    }

    Run-Step 'Configure' {
        Invoke-Native 'cmake' @('-S',$Source,'-B',$Build,'-G','Ninja','-DCMAKE_BUILD_TYPE=Release','-DRAWRXD_BUILD_TESTS=ON','-DENABLE_VULKAN=ON','-DRAWRXD_REQUIRE_PRODUCT_DEPS=ON')
    }

    Run-Step 'ReleaseBuild' {
        Invoke-Native 'cmake' @('--build',$Build,'--config','Release','--parallel','4')
    }

    Run-Step 'CoreCTest' {
        $exclude = 'r9700|rx7800|vulkan_dual_gpu_entropy_parity|entropy_parity_dual_concurrent'
        & ctest '--test-dir' $Build '-C' 'Release' '-E' $exclude '--output-on-failure' '--output-log' $CoreLog '--timeout' '180' '-j' '1'
        if ($LASTEXITCODE -ne 0) { throw "Core CTest failed; inspect $CoreLog" }
    }

    if ($RunGpu) {
        Run-Step 'GpuParity' {
            $exe = Join-Path $Build 'bin/reap_vulkan_dual_gpu_entropy_parity.exe'
            if (!(Test-Path $exe)) { $exe = Join-Path $Build 'reap_vulkan_dual_gpu_entropy_parity.exe' }
            if (!(Test-Path $exe)) { throw 'GPU parity executable was not produced' }
            $packages = Get-ChildItem -Path $Source,'E:\reap_build' -Filter '*.reapsc' -File -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
            if (!$packages) { throw 'No .reapsc package found for GPU parity' }
            & $exe $packages.FullName
            if ($LASTEXITCODE -ne 0) { throw "GPU parity failed with exit code $LASTEXITCODE" }
        }
    }

    $bins = Get-ChildItem -Path $Build -Filter '*.exe' -File -Recurse -ErrorAction SilentlyContinue | Sort-Object FullName
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $lines.Add('RawrXD Release Certification Receipt')
    $lines.Add("Timestamp: $((Get-Date).ToString('o'))")
    $lines.Add("Commit: $((& git rev-parse HEAD).Trim())")
    $lines.Add("DirtyFiles: $(@(git status --short) -join '; ')")
    foreach ($b in $bins) {
        $h = (Get-FileHash $b.FullName -Algorithm SHA256).Hash
        $lines.Add("$h  $($b.FullName)  ($($b.Length) bytes)")
    }
    $lines | Set-Content $Receipt -Encoding UTF8
    Gate-Pass 'Receipt' $Receipt
    Write-Host "ALL COMPLETED GATES RECORDED: $StateFile" -ForegroundColor Green
}
finally { Pop-Location }
