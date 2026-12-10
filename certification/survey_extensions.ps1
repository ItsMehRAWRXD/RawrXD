$root = "F:\rawrxd"
Write-Host "=== production source files ==="
$files = @(
 "src\modules\vscode_extension_api.cpp",
 "src\modules\vscode_extension_api.h",
 "src\modules\quickjs_extension_host.cpp",
 "src\modules\vsix_loader.cpp",
 "src\core\js_extension_host.cpp",
 "src\core\js_extension_host.hpp",
 "src\core\extension_polyfill_engine.cpp",
 "src\marketplace\vscode_marketplace.cpp",
 "src\marketplace\extension_marketplace.cpp",
 "src\marketplace\extension_marketplace_manager.cpp",
 "src\marketplace\vsix_installer.cpp",
 "src\marketplace\marketplace_ui_view.cpp",
 "src\marketplace\extension_auto_installer.cpp",
 "src\cli\cli_extension_commands.cpp",
 "include\marketplace\extension_marketplace_manager.h"
)
foreach ($f in $files) {
    $p = Join-Path $root $f
    if (Test-Path $p) {
        $len = (Get-Item $p).Length
        $lines = (Get-Content -LiteralPath $p -ErrorAction SilentlyContinue | Measure-Object -Line).Lines
        Write-Host ("  [PRESENT] {0,-55} {1,8} bytes {2,6} lines" -f $f, $len, $lines)
    } else {
        Write-Host ("  [MISSING] {0}" -f $f)
    }
}

Write-Host ""
Write-Host "=== QuickJS third-party ==="
foreach ($d in @("3rdparty\quickjs", "3rdparty\quickjs_ng", "3rdparty\quickjs_ng_disabled")) {
    $p = Join-Path $root $d
    if (Test-Path $p) {
        $q = Join-Path $p "quickjs.c"
        Write-Host ("  [PRESENT] {0}  quickjs.c={1}" -f $d, (Test-Path $q))
    } else {
        Write-Host ("  [MISSING] {0}" -f $d)
    }
}

Write-Host ""
Write-Host "=== CLI dispatch ==="
foreach ($f in @("src\rawr_cli.cpp", "src\cli\rawr_cli.cpp", "src\cli\main.cpp")) {
    $p = Join-Path $root $f
    if (Test-Path $p) { Write-Host ("  [PRESENT] {0}" -f $f) }
}
Write-Host ""
Write-Host "=== CLI command table ==="
$cli = Join-Path $root "src\rawr_cli.cpp"
if (Test-Path $cli) {
    Select-String -LiteralPath $cli -Pattern "strcmp\(argv\[|command ==|cmd ==|else if \(cmd" | Select-Object -First 30 | ForEach-Object { "  $($_.LineNumber): $($_.Line.Trim())" }
}
