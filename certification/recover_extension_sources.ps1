# ============================================================================
#  Recovers the VS Code extension subsystem into the production source tree.
#
#  The extension sources exist in several generations of the RawrXD tree but
#  are absent from the canonical tree at F:\rawrxd\src, so the production
#  build has no extension support at all.
#
#  Three sources are used, deliberately:
#
#    * F:\rawrxd-p1-promote\Full Source\src  - a coherent source drop. The
#      relative include paths inside these files match this layout, so the
#      group is copied as a set.
#
#    * F:\rawrxd\~dev\rawrxd\src               - the newest revision of the
#      JavaScript extension host, the polyfill engine and the marketplace
#      client. These sit at the same relative path in both trees.
#
#    * F:\rawrxd\.kilo\worktrees\thorn-measure\3rdparty\quickjs_ng
#      - the complete QuickJS engine. The production tree only carries a
#      stub, which is why the extension host silently falls back to
#      returning constants instead of executing JavaScript.
#
#  The script verifies that every local #include in every copied file
#  resolves, and reports anything that does not.
# ============================================================================
param(
    [string]$Dest = "F:\rawrxd\src",
    [string]$Base  = "F:\rawrxd-p1-promote\Full Source\src",
    [string]$Newer = "F:\rawrxd\~dev\rawrxd\src",
    [string]$Inc   = "F:\rawrxd-p1-promote\Full Source\src\backup_include\include",
    [string]$QuickJs = "F:\rawrxd\.kilo\worktrees\thorn-measure\3rdparty\quickjs_ng",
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

# ---- The coherent base drop, at the same relative path ----
$baseFiles = @(
    "marketplace\extension_marketplace.cpp",
    "marketplace\extension_marketplace.hpp",
    "marketplace\extension_marketplace_manager.cpp",
    "marketplace\marketplace_ui_view.cpp",
    "marketplace\offline_cache_store.cpp",
    "marketplace\offline_cache_store.h",
    "marketplace\vsix_installer.cpp",
    "marketplace\vsix_installer.h",
    "marketplace\enterprise_policy_engine.cpp",
    "marketplace\enterprise_policy_engine.h",
    "core\js_extension_host.cpp",
    "core\js_extension_host.hpp",
    "core\extension_polyfill_engine.cpp",
    "core\vscode_marketplace.cpp",
    "modules\quickjs_extension_host.cpp",
    "modules\quickjs_node_shims.cpp",
    "modules\quickjs_vscode_bindings.cpp",
    "modules\vscode_extension_api.cpp",
    "modules\vscode_extension_api.h",
    "marketplace\vsix_loader.cpp",
    "marketplace\vsix_loader.h",
    "cli\cli_extension_commands.cpp",
    "ui\tool_action_status.h"
)

# ---- Headers the base drop keeps in its backup_include directory ----
$incFiles = @(
    "quickjs_extension_host.h"
)

# ---- The newest revisions, overlaid at the same relative path ----
$newerFiles = @(
    "core\js_extension_host.cpp",
    "core\js_extension_host.hpp",
    "core\extension_polyfill_engine.cpp",
    "core\model_memory_hotpatch.hpp",
    "core\vscode_marketplace.cpp"
)

$copied = 0
$missing = @()

foreach ($rel in $baseFiles) {
    if (Copy-File (Join-Path $Base $rel) (Join-Path $Dest $rel)) { $copied++ } else { $missing += $rel }
}
foreach ($rel in $incFiles) {
    if (Copy-File (Join-Path $Inc $rel) (Join-Path $Dest "modules\$rel")) { $copied++ } else { $missing += "include: $rel" }
}
foreach ($rel in $newerFiles) {
    if (Copy-File (Join-Path $Newer $rel) (Join-Path $Dest $rel)) { $copied++ } else { $missing += "newer: $rel" }
}

Write-Host "copied $copied file(s) into $Dest"
if ($missing.Count -gt 0) {
    Write-Host "not found in any source:"
    foreach ($m in $missing) { Write-Host "   $m" }
}

# ---------------------------------------------------------------------------
# QuickJS: the real JavaScript engine
# ---------------------------------------------------------------------------
if (Test-Path $QuickJs) {
    if (-not (Test-Path $QuickJsDest)) { New-Item -ItemType Directory -Path $QuickJsDest -Force | Out-Null }
    Copy-Item -Path (Join-Path $QuickJs "*") -Destination $QuickJsDest -Recurse -Force
    $q = Join-Path $QuickJsDest "quickjs.c"
    $qh = Join-Path $QuickJsDest "quickjs.h"
    Write-Host ("QuickJS installed: quickjs.c={0} quickjs.h={1}" -f (Test-Path $q), (Test-Path $qh))
} else {
    Write-Host "QuickJS source tree not found at $QuickJs"
}

# ---------------------------------------------------------------------------
# Verify that every local #include in the copied files resolves
# ---------------------------------------------------------------------------
Write-Host ""
Write-Host "=== local include resolution ==="
$unresolved = @()
$checked = 0
$all = @($baseFiles + $newerFiles + ($incFiles | ForEach-Object { "modules\$_" }) | Select-Object -Unique)
foreach ($rel in $all) {
    $path = Join-Path $Dest $rel
    if (-not (Test-Path $path)) { continue }
    $dir = Split-Path -Parent $path
    foreach ($line in (Get-Content -LiteralPath $path -ErrorAction SilentlyContinue)) {
        if ($line -match '^\s*#include\s+"([^"]+)"') {
            $inc = $Matches[1]
            $checked++
            $resolved = $false
            foreach ($candidate in @(
                (Join-Path $dir $inc),
                (Join-Path $Dest $inc),
                (Join-Path (Split-Path -Parent $dir) $inc),
                (Join-Path $QuickJsDest $inc),
                (Join-Path "F:\rawrxd\include" $inc))) {
                if (Test-Path $candidate) { $resolved = $true; break }
            }
            if (-not $resolved) { $unresolved += ("{0} -> {1}" -f $rel, $inc) }
        }
    }
}

Write-Host ("checked {0} local include(s)" -f $checked)
if ($unresolved.Count -gt 0) {
    Write-Host "UNRESOLVED:"
    foreach ($u in ($unresolved | Select-Object -Unique)) { Write-Host "   $u" }
} else {
    Write-Host "all local includes resolve"
}
