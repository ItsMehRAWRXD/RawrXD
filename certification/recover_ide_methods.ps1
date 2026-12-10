param(
    [string]$Worktree = "F:\rawrxd\.worktrees\codex-d1-opmajor\src\win32app",
    [string]$Prod     = "F:\rawrxd\src\win32app"
)
# Recovers the Win32IDE methods that the production header declares but the
# production translation units never define.
#
# Four methods are declared in Win32IDE.h and used by the window procedure,
# but their definitions are absent from the production tree:
#
#   onESPEvent                     posts an agent telemetry event to the ESP list
#   handleESPEvent                window message entry for ESP events
#   handleAgenticLoopProgress     agentic loop progress
#   handleAgenticLoopToolResult   agentic loop tool result
#   handleAgenticLoopComplete     agentic loop completion
#
# The definitions are recovered from a worktree that contains them.

$ErrorActionPreference = 'Stop'

function Extract-Block {
    param([string[]]$Lines, [string]$Signature, [int]$MaxLines = 120)
    $start = -1
    for ($i = 0; $i -lt $Lines.Count; $i++) {
        if ($Lines[$i] -match $Signature) { $start = $i; break }
    }
    if ($start -lt 0) { return $null }

    # Walk back over an attached comment block.
    $begin = $start
    for ($j = $start - 1; $j -ge 0; $j--) {
        if ($Lines[$j] -match '^\s*//') { $begin = $j } else { break }
    }

    # Find the end of the function body by brace balance.
    $depth = 0
    $seen = $false
    $end = $start
    for ($i = $start; $i -lt $Lines.Count -and $i -lt ($start + $MaxLines); $i++) {
        foreach ($ch in $Lines[$i].ToCharArray()) {
            if ($ch -eq '{') { $depth++; $seen = $true }
            elseif ($ch -eq '}') { $depth-- }
        }
        if ($seen -and $depth -eq 0) { $end = $i; break }
    }
    return $Lines[$begin..$end]
}

function Append-Block {
    param([string]$Path, [string[]]$Block, [string]$Label)
    if (-not $Block) { Write-Host "  [MISS] $Label"; return $false }
    $text = (Get-Content -LiteralPath $Path -Raw) -replace "`r`n", "`n"
    $sig = $Block | Where-Object { $_ -match '^\s*(LRESULT|void|bool|std::string)\s+\w+::' } | Select-Object -First 1
    if ($text -match [regex]::Escape($sig.Trim())) {
        Write-Host "  [SKIP] $Label (already present)"
        return $true
    }
    $text = $text.TrimEnd() + "`n`n" + ($Block -join "`n") + "`n"
    Set-Content -LiteralPath $Path -Value ($text -replace "`n", "`r`n") -NoNewline
    Write-Host "  [OK]   $Label"
    return $true
}

Write-Host "=== recovering the Win32IDE methods ==="

$wtUi  = Get-Content -LiteralPath (Join-Path $Worktree "Win32IDE_VSCodeUI.cpp")
$wtAcm = Get-Content -LiteralPath (Join-Path $Worktree "Win32IDE_AgentCommands.cpp")

$prodUi  = Join-Path $Prod "Win32IDE_VSCodeUI.cpp"
$prodAcm = Join-Path $Prod "Win32IDE_AgentCommands.cpp"

Append-Block -Path $prodUi -Label "updateESPPanel"       -Block (Extract-Block -Lines $wtUi -Signature 'void Win32IDE::updateESPPanel')
Append-Block -Path $prodUi -Label "onESPEvent"           -Block (Extract-Block -Lines $wtUi -Signature 'void Win32IDE::onESPEvent')
Append-Block -Path $prodUi -Label "handleESPEvent"       -Block (Extract-Block -Lines $wtUi -Signature 'LRESULT Win32IDE::handleESPEvent')

Append-Block -Path $prodAcm -Label "handleAgenticLoopProgress"   -Block (Extract-Block -Lines $wtAcm -Signature 'LRESULT Win32IDE::handleAgenticLoopProgress')
Append-Block -Path $prodAcm -Label "handleAgenticLoopToolResult" -Block (Extract-Block -Lines $wtAcm -Signature 'LRESULT Win32IDE::handleAgenticLoopToolResult')
Append-Block -Path $prodAcm -Label "handleAgenticLoopComplete"   -Block (Extract-Block -Lines $wtAcm -Signature 'LRESULT Win32IDE::handleAgenticLoopComplete')

Write-Host ""
Write-Host "=== the recovered definitions ==="
foreach ($p in @($prodUi, $prodAcm)) {
    Select-String -LiteralPath $p -Pattern "Win32IDE::(updateESPPanel|onESPEvent|handleESPEvent|handleAgenticLoop\w+)" |
        ForEach-Object { Write-Host ("  {0}:{1}  {2}" -f (Split-Path -Leaf $_.Path), $_.LineNumber, $_.Line.Trim()) }
}
