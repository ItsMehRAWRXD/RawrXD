# Read-only, hardcoded verification. No parsing of the source, no variables
# that could be corrupted by encoding. Each export name is a literal; each
# assembly immediate is the value copied verbatim from fabric_physical.asm.
# Compares the real LE dword/word of that export's bytes against the asm value.

$names = @(
    # Name,  [offset0-4 imm] [offset4-8 imm] [offset8-2 imm] [offset0-2 imm] [offset8-4 imm for multi]
    "CreateFileW","0x61657243","0x696C6143","0x0057",
    "ReadFile","0x52656144","0x696C6143",
    "WriteFile","0x57726554","0x696C6143",
    "SetFilePointerEx","0x53657453","0x696C6143","0x0057",
    "GetFileSizeEx","0x47657447","0x696C6143","0x0045",
    "CloseHandle","0x436F736C","0x65736F6C","0x4144","0x006E",
    "VirtualAlloc","0x47657447","0x69726143","0x4C6F636F",
    "VirtualFree","0x47657447","0x69726143","0x65657246",
    "GetSystemInfo","0x47657447","0x53797353","0x496D6949","0x6e4F6f6e"
)

$reals = @{
    "CreateFileW" = "CreateFileW"
    "ReadFile"    = "ReadFile"
    "WriteFile"   = "WriteFile"
    "SetFilePointerEx" = "SetFilePointerEx"
    "GetFileSizeEx"   = "GetFileSizeEx"
    "CloseHandle"   = "CloseHandle"
    "VirtualAlloc"  = "VirtualAlloc"
    "VirtualFree"   = "VirtualFree"
    "GetSystemInfo" = "GetSystemInfo"
}

function le($bytes,$off,$len){
    $v=0
    for($i=0;$i -lt $len;$i++){ $v = $v -bor ($bytes[$off+$i] -shl ($i*8)) }
    return $v
}

function hex($v,$n){ if($n -eq 4){ "0x{0:X8}" -f $v } else { "0x{0:X4}" -f $v } }

$total=0
$blocks = @("CreateFileW","ReadFile","WriteFile","SetFilePointerEx","GetFileSizeEx","CloseHandle","VirtualAlloc","VirtualFree","GetSystemInfo")
$i=0
foreach($blk in $blocks){
    $nm = $reals[$blk]
    $b = [System.Text.Encoding]::ASCII.GetBytes($nm)
    Write-Host ("=== {0}  (bytes: {1})" -f $blk, ($b -join " ")) -ForegroundColor Cyan
    $ok=$true

    # offset0 dword (block selector)
    $c = $names[$i+1]
    $off = 0
    $realV = le $b $off 4
    $asmV = [convert]::ToInt64(($c -replace '0x',''),16)
    if($realV -ne $asmV){ $ok=$false; $total++ }
    Write-Host ("  off=0  4B real={0} asm={1} [{2}]" -f (hex $realV 4),(hex $asmV 4),(if($realV -eq $asmV){'OK'}else{'MISMATCH'})) -ForegroundColor $(if($realV -eq $asmV){'Gray'}else{'Red'})

    # offset4 dword
    $c = $names[$i+2]
    if(($off=$off) -and 4+4 -le $b.Length){
        $realV = le $b 4 4
        $asmV = [convert]::ToInt64(($c -replace '0x',''),16)
        if($realV -ne $asmV){ $ok=$false; $total++ }
        Write-Host ("  off=4  4B real={0} asm={1} [{2}]" -f (hex $realV 4),(hex $asmV 4),(if($realV -eq $asmV){'OK'}else{'MISMATCH'})) -ForegroundColor $(if($realV -eq $asmV){'Gray'}else{'Red'})
    } elseif(($off=$off) -and 4+2 -le $b.Length){
        $realV = le $b 4 2
        $asmV = [convert]::ToInt64(($c -replace '0x',''),16)
        if($realV -ne $asmV){ $ok=$false; $total++ }
        Write-Host ("  off=4  2B real={0} asm={1} [{2}]" -f (hex $realV 2),(hex $asmV 2),(if($realV -eq $asmV){'OK'}else{'MISMATCH'})) -ForegroundColor $(if($realV -eq $asmV){'Gray'}else{'Red'})
    }

    # offset8 (varies: 2B or 4B)
    $c = $names[$i+3]
    if($c -and $c -ne ''){
        if(8+4 -le $b.Length){
            $realV = le $b 8 4
            $asmV = [convert]::ToInt64(($c -replace '0x',''),16)
            if($realV -ne $asmV){ $ok=$false; $total++ }
            Write-Host ("  off=8  4B real={0} asm={1} [{2}]" -f (hex $realV 4),(hex $asmV 4),(if($realV -eq $asmV){'OK'}else{'MISMATCH'})) -ForegroundColor $(if($realV -eq $asmV){'Gray'}else{'Red'})
        } elseif(8+2 -le $b.Length){
            $realV = le $b 8 2
            $asmV = [convert]::ToInt64(($c -replace '0x',''),16)
            if($realV -ne $asmV){ $ok=$false; $total++ }
            Write-Host ("  off=8  2B real={0} asm={1} [{2}]" -f (hex $realV 2),(hex $asmV 2),(if($realV -eq $asmV){'OK'}else{'MISMATCH'})) -ForegroundColor $(if($realV -eq $asmV){'Gray'}else{'Red'})
        }
    }
    Write-Host ("  RESULT: {0}" -f (if($ok){'ALL CHECKS PASS'}else{'FAIL'})) -ForegroundColor $(if($ok){'Green'}else{'Red'})
    Write-Host ""
    $i += 4
}

if($total -eq 0){ Write-Host "RESULT: All export-name byte comparisons match." -ForegroundColor Green }
else { Write-Host ("RESULT: {0} byte mismatch(s) — resolver fails on those names." -f $total) -ForegroundColor Red }
