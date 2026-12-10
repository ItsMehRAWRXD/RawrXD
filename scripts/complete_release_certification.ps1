[CmdletBinding()]
param(
    [string]$Source = '',
    [string]$Build = '',
    [switch]$RunGpu
)

$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($Source)) { $Source = Split-Path -Parent $PSScriptRoot }
$ScriptPath = Join-Path $PSScriptRoot (Split-Path -Leaf $PSCommandPath)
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
function Get-BuildBinaryDigest {
    $rows = New-Object 'System.Collections.Generic.List[string]'
    foreach ($bin in (Get-ChildItem -Path $Build -Filter '*.exe' -File -Recurse -ErrorAction SilentlyContinue | Sort-Object FullName)) {
        $hash = (Get-FileHash -LiteralPath $bin.FullName -Algorithm SHA256).Hash.ToLower()
        $rows.Add("$($bin.FullName)`0$hash`0$($bin.Length)")
    }
    $payload = [Text.Encoding]::UTF8.GetBytes(($rows -join "`n"))
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return (($sha.ComputeHash($payload) | ForEach-Object { $_.ToString('x2') }) -join '') }
    finally { $sha.Dispose() }
}
$ExistingBinaryDigest = if ($State.ContainsKey('tested_binary_sha256')) { [string]$State['tested_binary_sha256'] } else { '' }
$CurrentBinaryDigest = Get-BuildBinaryDigest
if ($ExistingBinaryDigest -and $ExistingBinaryDigest -ne $CurrentBinaryDigest) {
    Write-Warning 'Tested executable identity changed; invalidating prior gate results.'
    $State = @{}
}
function Get-WorkingTreeContentDigest {
    $paths = @(git ls-files --cached --modified --others --exclude-standard)
    $rows = New-Object 'System.Collections.Generic.List[string]'
    foreach ($relative in ($paths | Sort-Object -Unique)) {
        $full = Join-Path $Source $relative
        $resolved = if (Test-Path -LiteralPath $full) { (Resolve-Path -LiteralPath $full).Path } else { '' }
        $inBuild = $resolved -and ($resolved -eq $Build -or $resolved.StartsWith($Build + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase))
        $isGeneratedReceipt = $resolved -and ($resolved -eq (Join-Path $Source 'RELEASE_CERTIFICATION_RECEIPT.txt'))
        if (!$inBuild -and !$isGeneratedReceipt -and (Test-Path -LiteralPath $full -PathType Leaf)) {
            $hash = (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLower()
            $rows.Add("$relative`0$hash")
        }
    }
    $payload = [Text.Encoding]::UTF8.GetBytes(($rows -join "`n"))
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return (($sha.ComputeHash($payload) | ForEach-Object { $_.ToString('x2') }) -join '') }
    finally { $sha.Dispose() }
}
$WorkingTreeContentDigest = Get-WorkingTreeContentDigest
function Get-ExecutionIdentity {
    $commit = (& git rev-parse HEAD).Trim()
    $dirty = (@(& git status --short) -join "`n")
    $config = "Build=$Build|RunGpu=$RunGpu|Generator=Ninja|CMake=Release;Tests=ON;Vulkan=ON;ProductDeps=ON"
    $inventory = 'SourceIntegrity,Configure,ReleaseBuild,CoreCTest,GpuParity,Receipt'
    $script_hash = (Get-FileHash -LiteralPath $ScriptPath -Algorithm SHA256).Hash
    $payload = "$commit`n$dirty`n$WorkingTreeContentDigest`n$config`n$inventory`n$script_hash"
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return (($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($payload)) | ForEach-Object { $_.ToString('x2') }) -join '')
    } finally { $sha.Dispose() }
}
$ExecutionIdentity = Get-ExecutionIdentity
if ($State.ContainsKey('execution_identity') -and $State.execution_identity -ne $ExecutionIdentity) {
    Write-Warning 'Certification state identity changed; invalidating all prior gate results.'
    $State = @{}
}
$State['execution_identity'] = $ExecutionIdentity
$State['source_commit'] = (& git rev-parse HEAD).Trim()
$State['dirty_files'] = @(& git status --short)
$State['working_tree_content_sha256'] = $WorkingTreeContentDigest
$State['configuration_identity'] = "Build=$Build|RunGpu=$RunGpu|Generator=Ninja|CMake=Release;Tests=ON;Vulkan=ON;ProductDeps=ON"
$State['mandatory_gate_inventory'] = 'SourceIntegrity,Configure,ReleaseBuild,CoreCTest,GpuParity,Receipt'
$State['certification_script_sha256'] = (Get-FileHash -LiteralPath $ScriptPath -Algorithm SHA256).Hash
Save-State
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
        $State['tested_binary_sha256'] = Get-BuildBinaryDigest
        Save-State
    }

    Run-Step 'CoreCTest' {
        $exclude = 'r9700|rx7800|vulkan_dual_gpu_entropy_parity|entropy_parity_dual_concurrent'
        & ctest '--test-dir' $Build '-C' 'Release' '-E' $exclude '--output-on-failure' '--output-log' $CoreLog '--timeout' '180' '-j' '1'
        if ($LASTEXITCODE -ne 0) { throw "Core CTest failed; inspect $CoreLog" }
        $incomplete = Select-String -LiteralPath $CoreLog -Pattern '\b(skipped|not run|not-run)\b' -CaseSensitive:$false
        if ($incomplete) { throw "Core CTest contained skipped/not-run tests; inspect $CoreLog" }
    }

    if ($RunGpu) {
        Run-Step 'GpuParity' {
            $exe = Join-Path $Build 'bin/reap_vulkan_dual_gpu_entropy_parity.exe'
            if (!(Test-Path $exe)) { $exe = Join-Path $Build 'reap_vulkan_dual_gpu_entropy_parity.exe' }
            if (!(Test-Path $exe)) { throw 'GPU parity executable was not produced' }
            $currentBinaryDigest = Get-BuildBinaryDigest
            if ($State.ContainsKey('tested_binary_sha256') -and $State['tested_binary_sha256'] -ne $currentBinaryDigest) {
                throw 'Release executable identity changed after the tested build'
            }
            $gpu = @(Get-CimInstance Win32_VideoController -ErrorAction Stop |
                Select-Object Name,PNPDeviceID,DriverVersion,DriverDate |
                Sort-Object Name,PNPDeviceID |
                ForEach-Object { "$($_.Name)|$($_.PNPDeviceID)|$($_.DriverVersion)|$($_.DriverDate)" })
            if (!$gpu) { throw 'No physical GPU identity was detected' }
            $gpuIdentity = ($gpu -join "`n")
            $gpuSha = [BitConverter]::ToString(([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($gpuIdentity)))).Replace('-', '').ToLower()
            if ($State.ContainsKey('gpu_identity_sha256') -and $State['gpu_identity_sha256'] -ne $gpuSha) {
                throw 'GPU identity changed after checkpoint creation'
            }
            $State['gpu_identity_sha256'] = $gpuSha
            $State['gpu_identity'] = $gpu
            Save-State
            $packages = Get-ChildItem -Path $Source,'E:\reap_build' -Filter '*.reapsc' -File -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
            if (!$packages) { throw 'No .reapsc package found for GPU parity' }
            $packageHash = (Get-FileHash -LiteralPath $packages.FullName -Algorithm SHA256).Hash.ToLower()
            if ($State.ContainsKey('tested_model_sha256') -and $State['tested_model_sha256'] -ne $packageHash) {
                throw 'GPU model/package hash changed after checkpoint creation'
            }
            $State['tested_model_sha256'] = $packageHash
            $State['tested_model_path'] = $packages.FullName
            Save-State
            & $exe $packages.FullName
            if ($LASTEXITCODE -ne 0) { throw "GPU parity failed with exit code $LASTEXITCODE" }
        }
    }

    $finalBinaryDigest = Get-BuildBinaryDigest
    if ($State.ContainsKey('tested_binary_sha256') -and $State['tested_binary_sha256'] -ne $finalBinaryDigest) {
        throw 'Final receipt rejected: executable identity changed after certification'
    }
    if ($RunGpu -and $State.ContainsKey('tested_model_sha256')) {
        $finalPackage = Get-ChildItem -Path $Source,'E:\reap_build' -Filter '*.reapsc' -File -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
        if (!$finalPackage -or (Get-FileHash -LiteralPath $finalPackage.FullName -Algorithm SHA256).Hash.ToLower() -ne $State['tested_model_sha256']) {
            throw 'Final receipt rejected: model/package identity changed after certification'
        }
    }
    $bins = Get-ChildItem -Path $Build -Filter '*.exe' -File -Recurse -ErrorAction SilentlyContinue | Sort-Object FullName
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $lines.Add('RawrXD Release Certification Receipt')
    $lines.Add("Timestamp: $((Get-Date).ToString('o'))")
    $lines.Add("Commit: $((& git rev-parse HEAD).Trim())")
    $lines.Add("DirtyFiles: $(@(git status --short) -join '; ')")
    if ($State.ContainsKey('tested_model_sha256')) { $lines.Add("ModelSHA256: $($State['tested_model_sha256'])  $($State['tested_model_path'])") }
    if ($State.ContainsKey('gpu_identity_sha256')) { $lines.Add("GpuIdentitySHA256: $($State['gpu_identity_sha256'])") }
    if ($RunGpu) {
        $lines.Add('CertificationDisposition: FULL_GPU_REQUESTED')
    } else {
        $lines.Add('CertificationDisposition: PARTIAL_GPU_NOT_RUN')
        $State['GpuParity'] = [ordered]@{ status = 'NOT_RUN'; reason = 'Run with -RunGpu for full release certification'; timestamp = (Get-Date).ToString('o') }
        Save-State
    }
    foreach ($b in $bins) {
        $h = (Get-FileHash $b.FullName -Algorithm SHA256).Hash
        $lines.Add("$h  $($b.FullName)  ($($b.Length) bytes)")
    }
    $mandatory = @('SourceIntegrity','Configure','ReleaseBuild','CoreCTest')
    if ($RunGpu) { $mandatory += 'GpuParity' }
    $allMandatoryPass = ($mandatory | ForEach-Object { $State.ContainsKey($_) -and $State[$_].status -eq 'PASS' }) -notcontains $false
    $eligible = $RunGpu -and $allMandatoryPass
    $State['promotion_eligible'] = if ($eligible) { 'ELIGIBLE_PENDING_EXTERNAL_REVIEW' } else { 'DENIED' }
    $lines.Add("PromotionEligibility: $($State['promotion_eligible'])")
    if (!$eligible -and $RunGpu) { throw 'Promotion denied: mandatory certification gates are incomplete' }
    $lines | Set-Content $Receipt -Encoding UTF8
    Gate-Pass 'Receipt' $Receipt
    if ($RunGpu) {
        Write-Host "ALL REQUESTED GATES RECORDED: $StateFile" -ForegroundColor Green
    } else {
        Write-Warning "PARTIAL CERTIFICATION RECORDED; GPU parity was not run."
    }
}
finally { Pop-Location }
