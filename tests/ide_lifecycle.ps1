param(
    [Parameter(Mandatory)][string]$Exe,
    [Parameter(Mandatory)][string]$WorkDir,
    [string]$Model = ''
)
$ErrorActionPreference = 'Stop'
$dir = Join-Path $WorkDir 'lifecycle'
if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
New-Item -ItemType Directory -Force (Join-Path $dir '.rawrxd'), (Join-Path $dir 'profile') | Out-Null
$env:RAWRXD_LOG_DIR = $dir
$env:RAWRXD_IDE_LOG = Join-Path $dir 'ide.log'
$env:RAWRXD_TERM_RECEIPT = Join-Path $dir 'term.txt'
$env:RAWRXD_FABRIC_BUDGET_MB = ''
$env:RAWRXD_CHAT_BACKEND = ''
$env:RAWRXD_MODEL_PATH = ''
$env:RAWRXD_OLLAMA_URL = ''
$failed = $false
function Report($name, $ok, $detail) {
    "$name=$(if ($ok) { 'PASS' } else { 'FAIL' }) $detail" | Tee-Object -Append (Join-Path $dir 'result.txt')
    if (-not $ok) { $script:failed = $true }
}
function Launch($name, $arguments) {
    $p = Start-Process -FilePath $Exe -ArgumentList $arguments -WorkingDirectory $dir -PassThru `
        -RedirectStandardOutput (Join-Path $dir "$name.out") -RedirectStandardError (Join-Path $dir "$name.err")
    $null = $p.Handle
    return $p
}

if ($Model -and (Test-Path $Model)) { $env:RAWRXD_MODELS_DIR = Split-Path -Parent (Resolve-Path $Model) }
$p = Launch 'health' '--health-check'
$done = $p.WaitForExit(60000)
if (-not $done) { Stop-Process -Id $p.Id -Force }
$health = Get-Content (Join-Path $dir 'health.out') -Raw
$ready = $health -match 'ollama:11434=UP' -and $health -match 'models=[1-9]'
$expect = if ($ready) { 0 } else { 1 }
Report 'HEALTH' ($done -and $health -match 'IDE_HEALTH=' -and $p.ExitCode -eq $expect) "exit=$($p.ExitCode) ready=$ready"
$env:RAWRXD_MODELS_DIR = '' 

$p = Launch 'term' '--term-smoke --term-quit'
$done = $p.WaitForExit(60000)
if (-not $done) { Stop-Process -Id $p.Id -Force }
$term = if (Test-Path $env:RAWRXD_TERM_RECEIPT) { Get-Content $env:RAWRXD_TERM_RECEIPT -Raw } else { '' }
Report 'TERMINAL' ($done -and $p.ExitCode -eq 0 -and $term -match 'CONPTY=PASS' -and $term -match 'ALIVE_ECHO=PASS') "exit=$($p.ExitCode)"

$profileDir = Join-Path $dir 'profile'
$p = Launch 'window' "--user-data-dir=$profileDir"
$hwnd = [IntPtr]::Zero
for ($i = 0; $i -lt 240 -and -not $p.HasExited; $i++) {
    $p.Refresh()
    $hwnd = $p.MainWindowHandle
    if ($hwnd -ne [IntPtr]::Zero) { break }
    Start-Sleep -Milliseconds 250
}
Report 'STARTUP' ($hwnd -ne [IntPtr]::Zero) "hwnd=$hwnd"
if ($hwnd -ne [IntPtr]::Zero) {
    Start-Sleep -Seconds 8
    $null = $p.CloseMainWindow()
    $done = $p.WaitForExit(45000)
    if (-not $done) { Stop-Process -Id $p.Id -Force }
    Report 'SHUTDOWN' ($done -and $p.ExitCode -eq 0) "exit=$($p.ExitCode)"
    Report 'SESSION_SAVED' ((Test-Path (Join-Path $profileDir 'ide_session.json')) -and (Test-Path (Join-Path $profileDir 'settings.json'))) ''
} elseif (-not $p.HasExited) { Stop-Process -Id $p.Id -Force }

if ($failed) { exit 1 } else { exit 0 }
