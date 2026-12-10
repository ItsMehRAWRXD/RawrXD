param(
    [string]$Root = "F:\rawrxd",
    [int]$MaxDepth = 6
)
# Scans the source tree for local #include directives that do not resolve
# against the include paths, so that a broken header is found without
# running a full build.

$ErrorActionPreference = 'Stop'

$includeRoots = @(
    "$Root\src",
    "$Root\src\core",
    "$Root\src\modules",
    "$Root\src\marketplace",
    "$Root\src\cli",
    "$Root\src\win32app",
    "$Root\src\project_wizard",
    "$Root\src\ui",
    "$Root\src\qtapp",
    "$Root\src\platform",
    "$Root\src\utils",
    "$Root\src\deep2",
    "$Root\src\agent",
    "$Root\src\agentic",
    "$Root\src\agents",
    "$Root\src\integration",
    "$Root\src\security",
    "$Root\src\tools",
    "$Root\src\ast_parser",
    "$Root\src\kernels",
    "$Root\src\obj",
    "$Root\src\pe_writer_production",
    "$Root\src\production",
    "$Root\src\self_hosting",
    "$Root\src\sovereign",
    "$Root\src\plugins",
    "$Root\src\plugin_system",
    "$Root\src\sandbox",
    "$Root\src\terminal",
    "$Root\src\ide",
    "$Root\src\gui",
    "$Root\src\editor_bridge",
    "$Root\src\engine_bindings",
    "$Root\src\marketplace",
    "$Root\src\debug",
    "$Root\src\model_loader",
    "$Root\include",
    "$Root\include\logging",
    "$Root\include\marketplace",
    "$Root\3rdparty\quickjs_ng",
    "$Root\3rdparty\quickjs_ng\quickjs"
)

$existing = @{}
foreach ($r in $includeRoots) {
    if (-not (Test-Path $r)) { continue }
    $existing[$r.ToLower()] = $true
}

# Collect every header and source file.
$files = Get-ChildItem -Path "$Root\src", "$Root\include" -Recurse -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Extension -in @('.h', '.hpp', '.cpp', '.c', '.inl') }

$missing = @{}
$pattern = '^\s*#\s*include\s+"([^"]+)"'

foreach ($file in $files) {
    $dir = $file.DirectoryName
    foreach ($line in (Get-Content -LiteralPath $file.FullName -ErrorAction SilentlyContinue)) {
        if ($line -notmatch $pattern) { continue }
        $inc = $Matches[1]

        # A quoted include resolves relative to the including file first,
        # then against the include roots.
        $resolved = $false
        $candidate = Join-Path $dir $inc
        if (Test-Path $candidate) { $resolved = $true }
        if (-not $resolved) {
            foreach ($r in $includeRoots) {
                if (Test-Path (Join-Path $r $inc)) { $resolved = $true; break }
            }
        }
        if (-not $resolved) {
            $key = $inc.ToLower()
            if (-not $missing.ContainsKey($key)) {
                $missing[$key] = @{
                    Name = $inc
                    Count = 0
                    FirstFile = $file.FullName.Substring($Root.Length + 1)
                }
            }
            $missing[$key].Count++
        }
    }
}

Write-Host ("scanned {0} files" -f $files.Count)
Write-Host ("unresolved local includes: {0}" -f $missing.Count)
Write-Host ""
foreach ($key in ($missing.Keys | Sort-Object)) {
    $m = $missing[$key]
    Write-Host ("  {0,-46} referenced {1,4} time(s)" -f $m.Name, $m.Count)
    Write-Host ("      first: {0}" -f $m.FirstFile)
}
