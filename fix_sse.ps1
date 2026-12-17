$ErrorActionPreference = "Stop"

if ($args.Count -eq 0) {
    throw "Usage: fix_sse.ps1 <asm-file-path>"
}

$path = $args[0]

if (-not (Test-Path -LiteralPath $path)) {
    throw "Adaptive neural source not found: $path"
}

$backup = "$path.pre-sse-fix.bak"

if (-not (Test-Path -LiteralPath $backup)) {
    Copy-Item -LiteralPath $path -Destination $backup
    Write-Host "Backup created: $backup"
}

$source = [System.IO.File]::ReadAllText($path)

# Map SSE opcode families to required memory operand sizes.
$dwordOps = @(
    "movss","addss","subss","mulss","divss","minss","maxss","sqrtss",
    "ucomiss","comiss","cvtss2sd","cvtss2si","cvttss2si","movd"
)
$qwordOps = @(
    "movsd","addsd","subsd","mulsd","divsd","minsd","maxsd","sqrtsd",
    "ucomisd","comisd","cvtsd2ss","cvtsd2si","cvttsd2si","movq"
)
$xmmwordOps = @(
    "movups","movaps","movupd","movapd","movdqu","movdqa",
    "andps","andpd","andnps","andnpd","xorps","xorpd","orps","orpd",
    "addps","addpd","subps","subpd","mulps","mulpd","divps","divpd"
)

$sizeMap = @{}
foreach ($op in $dwordOps) { $sizeMap[$op] = "DWORD" }
foreach ($op in $qwordOps) { $sizeMap[$op] = "QWORD" }
foreach ($op in $xmmwordOps) { $sizeMap[$op] = "XMMWORD" }

$script:fixed = 0

# Match: optional indent, opcode, whitespace, then the rest of the line.
# Only process operands that contain '[' and don't already have ' PTR '.
$pattern = '(?m)^(?<indent>[ \t]*)(?<op>[A-Za-z][A-Za-z0-9]*)(?<space>[ \t]+)(?<args>.*)$'

$patched = [regex]::Replace(
    $source,
    $pattern,
    [System.Text.RegularExpressions.MatchEvaluator] {
        param($m)

        $op = $m.Groups["op"].Value.ToLowerInvariant()
        if (-not $sizeMap.ContainsKey($op)) {
            return $m.Value
        }

        $args = $m.Groups["args"].Value

        # Only SSE instructions have xmm registers in operands.
        if ($args -notmatch '(?i)\bxmm\d+\b') {
            return $m.Value
        }

        $parts = $args.Split(",")
        $changed = $false

        for ($i = 0; $i -lt $parts.Count; $i++) {
            $operand = $parts[$i].Trim()

            # Must contain a memory bracket.
            if ($operand -notmatch '\[') {
                continue
            }

            # Already has an explicit size specifier.
            if ($operand -match '(?i)\b(DWORD|QWORD|XMMWORD|BYTE|WORD) PTR\b') {
                continue
            }

            # Insert the size specifier before the bracket.
            $parts[$i] = [regex]::Replace(
                $operand,
                '^(\s*)(.+)$',
                {
                    param($p)
                    $p.Groups[1].Value + $sizeMap[$op] + " PTR " + $p.Groups[2].Value
                }
            )
            $changed = $true
            $script:fixed++
        }

        if (-not $changed) {
            return $m.Value
        }

        return (
            $m.Groups["indent"].Value +
            $m.Groups["op"].Value +
            $m.Groups["space"].Value +
            ($parts -join ",")
        )
    }
)

if ($patched -ne $source) {
    [System.IO.File]::WriteAllText(
        $path,
        $patched,
        [System.Text.UTF8Encoding]::new($false)
    )
    Write-Host "SSE memory operands corrected: $script:fixed"
} else {
    Write-Host "No changes needed."
}

Write-Host "Original preserved: $backup"
