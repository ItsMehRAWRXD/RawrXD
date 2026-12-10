param(
    [string]$Dest = "F:\rawrxd\src",
    [string]$Inc  = "F:\rawrxd\include",
    [string]$Base = "F:\rawrxd-p1-promote\Full Source",
    [string]$Recon = "F:\rawrxd-p1-promote\history\reconstructed",
    [string]$Newer = "F:\rawrxd\~dev\rawrxd",
    [string]$QuickJsDest = "F:\rawrxd\3rdparty\quickjs_ng"
)
$ErrorActionPreference = 'Stop'

function Copy-File($src, $dst) {
    if (-not (Test-Path $src)) { return $false }
    $dir = Split-Path -Parent $dst
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    Copy-Item -LiteralPath $src -Destination $dst -Force
    return $true
}

$copied = 0
$missing = @()

# ---- Public headers the canonical build expects under include/ ----
$publicHeaders = @(
    @{ src = "$Base\include\marketplace\extension_marketplace_manager.h"; dst = "$Inc\marketplace\extension_marketplace_manager.h" },
    @{ src = "$Base\include\marketplace\marketplace_ui_view.h";         dst = "$Inc\marketplace\marketplace_ui_view.h" },
    @{ src = "$Recon\include\license_enforcement.h";                     dst = "$Inc\license_enforcement.h" },
    @{ src = "$Recon\src\marketplace\extension_auto_installer.hpp";     dst = "$Dest\marketplace\extension_auto_installer.hpp" },
    @{ src = "$Newer\src\core\patch_result.hpp";                        dst = "$Dest\core\patch_result.hpp" },
    @{ src = "$Newer\src\core\vscode_marketplace.cpp";                   dst = "$Dest\core\vscode_marketplace.cpp" }
)
foreach ($h in $publicHeaders) {
    if (Copy-File $h.src $h.dst) { $copied++ } else { $missing += $h.src }
}

# ---- The reconstructed marketplace client and its header ----
foreach ($rel in @("marketplace\vscode_marketplace.cpp", "marketplace\vscode_marketplace.hpp")) {
    if (Copy-File "$Recon\src\$rel" (Join-Path $Dest $rel)) { $copied++ } else { $missing += $rel }
}

# ---- QuickJS: the code includes "quickjs/quickjs.h", so the headers are
#      also exposed under a quickjs/ subdirectory. ----
$qSub = Join-Path $QuickJsDest "quickjs"
if (-not (Test-Path $qSub)) { New-Item -ItemType Directory -Path $qSub -Force | Out-Null }
$qHeaders = Get-ChildItem $QuickJsDest -Filter "*.h" -ErrorAction SilentlyContinue
$qCopied = 0
foreach ($h in $qHeaders) {
    Copy-Item -LiteralPath $h.FullName -Destination (Join-Path $qSub $h.Name) -Force
    $qCopied++
}
Write-Host "QuickJS headers mirrored into quickjs/: $qCopied"

Write-Host "copied $copied additional file(s)"
if ($missing.Count -gt 0) {
    Write-Host "not found:"
    foreach ($m in $missing) { Write-Host "   $m" }
}
