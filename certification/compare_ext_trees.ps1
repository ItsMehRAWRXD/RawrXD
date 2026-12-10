$trees = @(
  @{ Name = "p1-promote/Full Source";      Path = "F:\rawrxd-p1-promote\Full Source\src" },
  @{ Name = "p1-promote/reconstructed";    Path = "F:\rawrxd-p1-promote\history\reconstructed\src" },
  @{ Name = "~dev/rawrxd";                 Path = "F:\rawrxd\~dev\rawrxd\src" }
)

$wanted = @(
  "core\js_extension_host.cpp", "core\js_extension_host.hpp",
  "core\extension_polyfill_engine.cpp", "core\vscode_marketplace.cpp",
  "modules\vscode_extension_api.cpp", "modules\vscode_extension_api.h",
  "modules\quickjs_extension_host.cpp", "modules\vsix_loader.cpp",
  "modules\vsix_loader_win32.cpp", "modules\quickjs_vscode_bindings.cpp",
  "modules\quickjs_node_shims.cpp",
  "marketplace\extension_marketplace.cpp", "marketplace\extension_marketplace.hpp",
  "marketplace\vscode_marketplace.cpp", "marketplace\vscode_marketplace.hpp",
  "marketplace\vsix_installer.cpp", "marketplace\vsix_installer.h",
  "marketplace\marketplace_ui_view.cpp", "marketplace\marketplace_ui_view.h",
  "marketplace\extension_marketplace_manager.cpp",
  "marketplace\extension_auto_installer.cpp", "marketplace\extension_auto_installer.hpp",
  "marketplace\enterprise_policy_engine.cpp", "marketplace\offline_cache_store.cpp",
  "cli\cli_extension_commands.cpp", "cli\cli_extension_commands.h"
)

Write-Host ("{0,-46} {1,12} {2,12} {3,12}" -f "FILE", "FullSource", "reconstruct", "~dev")
Write-Host ("-" * 90)
foreach ($w in $wanted) {
    $sizes = @()
    foreach ($t in $trees) {
        $p = Join-Path $t.Path $w
        if (Test-Path $p) { $sizes += (Get-Item $p).Length } else { $sizes += "-" }
    }
    $flag = ""
    if ($sizes[0] -ne "-" -and $sizes[1] -ne "-" -and [int]$sizes[1] -gt [int]$sizes[0]) { $flag = " <- newer" }
    if ($sizes[2] -ne "-" -and $sizes[0] -ne "-" -and [int]$sizes[2] -gt [int]$sizes[0]) { $flag = " <- ~dev newest" }
    Write-Host ("{0,-46} {1,12} {2,12} {3,12}{4}" -f $w, $sizes[0], $sizes[1], $sizes[2], $flag)
}

Write-Host ""
Write-Host "=== QuickJS availability ==="
foreach ($r in @("F:\rawrxd", "F:\rawrxd-p1-promote")) {
    Get-ChildItem -Path $r -Recurse -Filter "quickjs.c" -ErrorAction SilentlyContinue -Depth 5 | Select-Object -First 4 | ForEach-Object {
        Write-Host ("   {0,10}  {1}" -f $_.Length, $_.FullName)
    }
}
Get-ChildItem -Path "F:\rawrxd" -Recurse -Filter "quickjs.h" -ErrorAction SilentlyContinue -Depth 5 | Select-Object -First 4 | ForEach-Object {
    Write-Host ("   HEADER {0,10}  {1}" -f $_.Length, $_.FullName)
}
