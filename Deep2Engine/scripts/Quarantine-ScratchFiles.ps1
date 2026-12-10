# ============================================================================
# File: scripts/Quarantine-ScratchFiles.ps1
#
# Tidies the untracked scratch out of the two worktrees without destroying
# any of it.
#
# The files this moves are the ones an interrupted edit leaves behind: a
# copy of a source file at one moment, and the flight recorder's output.
# They are scratch, and they make the worktree's status unreadable.
#
# They are moved and not deleted. A copy of a file that was being edited is
# sometimes the only record of a change that has not landed, and the cost of
# being wrong about that is a lost afternoon. The quarantine directory is
# ignored, so the worktree's status is clean, and the files are still there
# to be looked at, or to be deleted by whoever owns them.
#
# Usage:
#   pwsh -File scripts\Quarantine-ScratchFiles.ps1
#   pwsh -File scripts\Quarantine-ScratchFiles.ps1 -Purge      # delete instead
#   pwsh -File scripts\Quarantine-ScratchFiles.ps1 -WhatIf      # show only
#
# Exit code 0 when the worktrees are clean afterwards.
# ============================================================================

param(
    [switch]$Purge,
    [switch]$WhatIf
)

$ErrorActionPreference = "Stop"

# The two worktrees, and what in each of them is scratch.
$targets = @(
    @{
        Name  = "Deep2Engine"
        Root  = "G:\VSC0de\Deep2Engine"
        Files = @("src\*.fix", "src\*.tmpfix", "src\*.bak")
    }
    @{
        Name  = "RawrXD"
        Root  = "G:\~dev\rawrxd"
        Files = @("models\*.gguf_flight.jsonl", "models\*.flight.jsonl")
    }
)

$moved = 0
$deleted = 0

foreach ($t in $targets) {
    if (-not (Test-Path -LiteralPath $t.Root)) {
        Write-Host "[quarantine] $($t.Name): the worktree is not there, skipping"
        continue
    }
    $scratch = Join-Path $t.Root ".scratch"
    $stamp = (Get-Date).ToString("yyyyMMdd-HHmmss")
    $bin = Join-Path $scratch "$stamp"

    foreach ($pattern in $t.Files) {
        $found = @(Get-ChildItem -Path (Join-Path $t.Root $pattern) -File -ErrorAction SilentlyContinue)
        if ($found.Count -eq 0) { continue }
        foreach ($f in $found) {
            $rel = $f.FullName.Substring($t.Root.Length).TrimStart('\')
            if ($WhatIf) {
                Write-Host "[quarantine] would move: $($t.Name)\$rel"
                continue
            }
            if ($Purge) {
                Remove-Item -LiteralPath $f.FullName -Force
                Write-Host "[quarantine] deleted: $($t.Name)\$rel"
                $deleted++
            } else {
                if (-not (Test-Path -LiteralPath $bin)) {
                    New-Item -ItemType Directory -Path $bin -Force | Out-Null
                }
                $dest = Join-Path $bin $rel
                $destDir = Split-Path -Parent $dest
                if (-not (Test-Path -LiteralPath $destDir)) {
                    New-Item -ItemType Directory -Path $destDir -Force | Out-Null
                }
                Move-Item -LiteralPath $f.FullName -Destination $dest -Force
                Write-Host "[quarantine] moved: $($t.Name)\$rel -> .scratch\$stamp\$rel"
                $moved++
            }
        }
    }
}

if ($WhatIf) {
    Write-Host "[quarantine] nothing was changed"
    exit 0
}

if ($moved -gt 0) {
    Write-Host "[quarantine] $moved file(s) moved into the scratch directories. They are not deleted and not tracked; the directories are ignored."
}
if ($deleted -gt 0) {
    Write-Host "[quarantine] $deleted file(s) deleted, as asked for with -Purge"
}
if ($moved -eq 0 -and $deleted -eq 0) {
    Write-Host "[quarantine] there was nothing to tidy"
}

# The state of each worktree afterwards.
#
# Only the scratch counts against the worktree's cleanliness. The evidence
# a certification run leaves under certification/ is an output, not noise,
# and it is reported here so that it can be committed rather than tidied
# away.
$clean = $true
foreach ($t in $targets) {
    if (-not (Test-Path -LiteralPath $t.Root)) { continue }
    Push-Location $t.Root
    $untracked = @(& git ls-files --others --exclude-standard 2>$null)
    Pop-Location
    if ($untracked.Count -eq 0) {
        Write-Host "[quarantine] $($t.Name): no untracked paths"
        continue
    }
    $scratchish = @($untracked | Where-Object {
        $_ -match '\.(fix|tmpfix|bak)$' -or $_ -like '*.gguf_flight.jsonl'
    })
    $evidence = @($untracked | Where-Object { $_ -notmatch '\.(fix|tmpfix|bak)$' -and $_ -notlike '*.gguf_flight.jsonl' })
    if ($evidence.Count) {
        Write-Host "[quarantine] $($t.Name): $($evidence.Count) untracked path(s) that are not scratch, left for their owners:"
        $evidence | Select-Object -First 10 | ForEach-Object { Write-Host "    $_" }
    }
    if ($scratchish.Count) {
        Write-Host "[quarantine] $($t.Name): $($scratchish.Count) scratch path(s) still untracked:"
        $scratchish | Select-Object -First 10 | ForEach-Object { Write-Host "    $_" }
        $clean = $false
    } else {
        Write-Host "[quarantine] $($t.Name): no scratch left untracked"
    }
}
exit $(if ($clean) { 0 } else { 1 })
