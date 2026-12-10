param(
    [string]$Root = "F:\rawrxd",
    [string]$Target = "WIN32IDE_SOURCES"
)
# Finds the local includes that a specific CMake target cannot resolve.
#
# The production source tree is a partial drop, so many headers are absent.
# Only the headers that a target actually compiles matter for whether that
# target builds, so the analysis is scoped to the target's source list.

$ErrorActionPreference = 'Stop'

$cmake = Join-Path $Root "CMakeLists.txt"
$lines = Get-Content -LiteralPath $cmake

# Collect the source list for the target. The sources may be listed
# directly in the add_executable call or in a set() block that the call
# then refers to.
$sources = New-Object System.Collections.Generic.List[string]
$addIndex = -1
for ($i = 0; $i -lt $lines.Count; $i++) {
    if ($lines[$i] -match "add_executable\(\s*$Target\b") { $addIndex = $i; break }
}
if ($addIndex -lt 0) { Write-Host "target $Target not found"; exit 1 }

# Walk forward to the closing paren, collecting the source-looking tokens
# and any set() blocks that feed the target.
$depth = 0
$buffer = ""
for ($i = $addIndex; $i -lt $lines.Count; $i++) {
    $line = $lines[$i]
    $buffer += " " + $line
    $opens = ([regex]::Matches($line, '\(')).Count
    $closes = ([regex]::Matches($line, '\)')).Count
    $depth += $opens - $closes
    if ($i -gt $addIndex -and $depth -le 0) { break }
}
foreach ($s in ($buffer -split '\s+')) {
    if ($s -match '\.(cpp|c|cc|cxx)$') { $sources.Add($s) }
}

# Also pick up any set() block the target refers to, for example
# WIN32IDE_SOURCES.
for ($i = 0; $i -lt $lines.Count; $i++) {
    if ($lines[$i] -notmatch "^\s*set\(\s*(\w+_SOURCES)\b") { continue }
    $name = $Matches[1]
    if ($buffer -notmatch "\b$name\b") { continue }
    for ($j = $i + 1; $j -lt $lines.Count; $j++) {
        $l = $lines[$j]
        if ($l -match '^\s*\)') { break }
        foreach ($s in ($l -split '\s+')) {
            if ($s -match '\.(cpp|c|cc|cxx)$') { $sources.Add($s) }
        }
    }
}

$sources = $sources | Sort-Object -Unique

Write-Host ("{0}: {1} source file(s) listed" -f $Target, $sources.Count)

# The include roots the target uses.
$includeRoots = @(
    "$Root\src", "$Root\src\core", "$Root\src\modules", "$Root\src\marketplace",
    "$Root\src\cli", "$Root\src\win32app", "$Root\src\project_wizard",
    "$Root\src\ui", "$Root\src\qtapp", "$Root\src\platform", "$Root\src\utils",
    "$Root\src\deep2", "$Root\src\agent", "$Root\src\agentic", "$Root\src\agents",
    "$Root\src\integration", "$Root\src\security", "$Root\src\tools",
    "$Root\src\ast_parser", "$Root\src\kernels", "$Root\src\obj",
    "$Root\src\pe_writer_production", "$Root\src\production", "$Root\src\self_hosting",
    "$Root\src\sovereign", "$Root\src\plugins", "$Root\src\plugin_system",
    "$Root\src\sandbox", "$Root\src\terminal", "$Root\src\ide", "$Root\src\gui",
    "$Root\src\editor_bridge", "$Root\src\engine_bindings", "$Root\src\debug",
    "$Root\src\model_loader", "$Root\include", "$Root\include\logging",
    "$Root\include\marketplace"
)

# Scan the target's sources and everything they include, transitively.
$pattern = '^\s*#\s*include\s+"([^"]+)"'
$missing = @{}
$scanned = 0
$queue = New-Object System.Collections.Generic.Queue[string]
foreach ($s in $sources) { $queue.Enqueue($s) }
$seen = @{}

while ($queue.Count -gt 0) {
    $rel = $queue.Dequeue()
    if ($seen.ContainsKey($rel)) { continue }
    $seen[$rel] = $true
    $path = Join-Path $Root $rel
    if (-not (Test-Path $path)) { continue }
    $scanned++
    $dir = Split-Path -Parent $path
    foreach ($line in (Get-Content -LiteralPath $path -ErrorAction SilentlyContinue)) {
        if ($line -notmatch $pattern) { continue }
        $inc = $Matches[1]
        $resolved = $false
        if (Test-Path (Join-Path $dir $inc)) {
            $resolved = $true
        } else {
            foreach ($r in $includeRoots) {
                if (Test-Path (Join-Path $r $inc)) { $resolved = $true; break }
            }
        }
        if ($resolved) {
            # Follow it if it is a local file.
            $target = Join-Path $dir $inc
            if (-not (Test-Path $target)) {
                foreach ($r in $includeRoots) {
                    $cand = Join-Path $r $inc
                    if (Test-Path $cand) { $target = $cand; break }
                }
            }
            if (Test-Path $target) {
                $relTarget = $target.Substring($Root.Length + 1)
                if (-not $seen.ContainsKey($relTarget)) { $queue.Enqueue($relTarget) }
            }
            continue
        }
        $key = $inc.ToLower()
        if (-not $missing.ContainsKey($key)) {
            $missing[$key] = @{ Name = $inc; Count = 0; First = $rel }
        }
        $missing[$key].Count++
    }
}

Write-Host ("transitively scanned {0} file(s)" -f $scanned)
Write-Host ("unresolved includes in the target: {0}" -f $missing.Count)
Write-Host ""
foreach ($key in ($missing.Keys | Sort-Object)) {
    $m = $missing[$key]
    Write-Host ("  {0,-46} x{1,-4} first: {2}" -f $m.Name, $m.Count, $m.First)
}
