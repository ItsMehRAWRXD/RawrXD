param([Parameter(Mandatory = $true)][string]$Directory)
# Fails unless every Genesis binary in $Directory imports only KERNEL32.dll.
$ErrorActionPreference = 'Stop'
$files = @(Get-ChildItem -LiteralPath $Directory -File | Where-Object { $_.Extension -in '.exe', '.dll' })
if ($files.Count -eq 0) { Write-Error "no Genesis binaries in $Directory" }
$failed = 0
foreach ($need in 'genesis.exe', 'rawrxd_genesis_v3_api.dll', 'genesis_closure_test.exe') {
    if ($files.Name -notcontains $need) { Write-Host "[FAIL] missing $need"; $failed++ }
}
foreach ($f in $files) {
    $b = [IO.File]::ReadAllBytes($f.FullName)
    $pe = [BitConverter]::ToInt32($b, 0x3C)
    $machine = [BitConverter]::ToUInt16($b, $pe + 4)
    $nsec = [BitConverter]::ToUInt16($b, $pe + 6)
    $optsz = [BitConverter]::ToUInt16($b, $pe + 20)
    $opt = $pe + 24
    $magic = [BitConverter]::ToUInt16($b, $opt)
    if ($machine -ne 0x8664 -or $magic -ne 0x20B) { Write-Host "[FAIL] $($f.Name) is not x64 PE32+"; $failed++; continue }
    $secs = @()
    for ($i = 0; $i -lt $nsec; $i++) {
        $s = $opt + $optsz + 40 * $i
        $secs += , @([BitConverter]::ToUInt32($b, $s + 12), [Math]::Max([BitConverter]::ToUInt32($b, $s + 8), [BitConverter]::ToUInt32($b, $s + 16)), [BitConverter]::ToUInt32($b, $s + 20))
    }
    $off = { param($rva) foreach ($s in $secs) { if ($rva -ge $s[0] -and $rva -lt $s[0] + $s[1]) { return [int]($rva - $s[0] + $s[2]) } }; throw "bad rva $rva" }
    $imp = [BitConverter]::ToUInt32($b, $opt + 120)
    $delay = [BitConverter]::ToUInt32($b, $opt + 112 + 13 * 8)
    $clr = [BitConverter]::ToUInt32($b, $opt + 112 + 14 * 8)
    $names = @()
    if ($imp -ne 0) {
        $d = & $off $imp
        while ([BitConverter]::ToUInt32($b, $d + 12) -ne 0) {
            $n = & $off ([BitConverter]::ToUInt32($b, $d + 12))
            $e = $n; while ($b[$e] -ne 0) { $e++ }
            $names += [Text.Encoding]::ASCII.GetString($b, $n, $e - $n)
            $d += 20
        }
    }
    $bad = @($names | Where-Object { $_ -ine 'KERNEL32.dll' })
    if ($bad.Count -or $delay -ne 0 -or $clr -ne 0) { Write-Host "[FAIL] $($f.Name) imports $($names -join ',')"; $failed++ }
    else { Write-Host "[PASS] $($f.Name) imports $($names -join ',')" }
}
if ($failed) { exit 1 }
exit 0
