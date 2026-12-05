# Comparator fixture harness (batch 078): CMP-01..CMP-15.
# Builds synthetic capture dirs and asserts the comparator's verdict.
$ErrorActionPreference = "Stop"
$cmp = "F:\rawrxd\build-r08\activation_compare.exe"
$root = "F:\rawrxd\build-r08\cmp_tests"
Remove-Item -Recurse -Force $root -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $root | Out-Null

function Write-F32([string]$path, [double[]]$vals) {
  $ms = New-Object System.IO.MemoryStream
  foreach ($v in $vals) { $b = [BitConverter]::GetBytes([single]$v); $ms.Write($b,0,4) }
  [System.IO.File]::WriteAllBytes($path, $ms.ToArray())
}
function Write-Raw([string]$path, [byte[]]$bytes) { [System.IO.File]::WriteAllBytes($path, $bytes) }
function New-Dir([string]$n) { $d = Join-Path $root $n; New-Item -ItemType Directory -Force -Path $d | Out-Null; return $d }
function Run-Cmp([string]$ref,[string]$prod,[int]$target=-1) {
  $o = & $cmp $ref $prod 1e-3 1e-3 $target 2>&1 | Out-String
  return @{ out=$o; code=$LASTEXITCODE }
}
$pass=0; $fail=0
function Check([string]$name,[bool]$cond,[string]$detail) {
  if($cond){ Write-Output "CMP_PASS $name"; $script:pass++ }
  else { Write-Output "CMP_FAIL $name :: $detail"; $script:fail++ }
}

# Base reference set: t0_embed, t0_l0_attn_norm, t0_l0_Q, t1_l0_attn (exercise ordering)
$ref = New-Dir "ref"
Write-F32 "$ref\t0_embed.bin" @(1,2,3,4)
Write-F32 "$ref\t0_l0_attn_norm.bin" @(0.5,0.5,0.5,0.5)
Write-F32 "$ref\t0_l0_Q.bin" @(1,0,0,0)
Write-F32 "$ref\t1_l0_attn.bin" @(2,2,2,2)
Write-F32 "$ref\t10_l0_attn.bin" @(9,9,9,9)   # t10 must sort AFTER t2/t1
Write-F32 "$ref\t2_l0_attn.bin" @(3,3,3,3)

# CMP-01 self
$p = New-Dir "cmp01"; Copy-Item "$ref\*" $p
$r = Run-Cmp $ref $p; Check "CMP-01" ($r.code -eq 0 -and $r.out -match "ACTIVATION_COMPARE_PASS") $r.out

# CMP-02 one modified activation
$p = New-Dir "cmp02"; Copy-Item "$ref\*" $p
Write-F32 "$p\t0_l0_Q.bin" @(1,0,0,1)   # changed
$r = Run-Cmp $ref $p; Check "CMP-02" ($r.code -ne 0 -and $r.out -match "DIVERGE") $r.out

# CMP-03 missing capture
$p = New-Dir "cmp03"; Copy-Item "$ref\*" $p; Remove-Item "$p\t1_l0_attn.bin"
$r = Run-Cmp $ref $p; Check "CMP-03" ($r.code -ne 0 -and $r.out -match "MISSING") $r.out

# CMP-04 extra capture
$p = New-Dir "cmp04"; Copy-Item "$ref\*" $p; Write-F32 "$p\t9_l9_extra.bin" @(0,0,0,0)
$r = Run-Cmp $ref $p; Check "CMP-04" ($r.code -ne 0 -and $r.out -match "EXTRA") $r.out

# CMP-05 different element count
$p = New-Dir "cmp05"; Copy-Item "$ref\*" $p; Write-F32 "$p\t0_embed.bin" @(1,2,3)  # 3 not 4
$r = Run-Cmp $ref $p; Check "CMP-05" ($r.code -ne 0) $r.out

# CMP-06 truncated payload (not multiple of 4)
$p = New-Dir "cmp06"; Copy-Item "$ref\*" $p; Write-Raw "$p\t0_embed.bin" ([byte[]]@(1,2,3))
$r = Run-Cmp $ref $p; Check "CMP-06" ($r.code -ne 0 -and $r.out -match "READ_FAIL|MISSING") $r.out

# CMP-07 NaN / inf
$p = New-Dir "cmp07"; Copy-Item "$ref\*" $p
Write-F32 "$p\t0_l0_attn_norm.bin" @([double]::NaN,0.5,0.5,0.5)
$r = Run-Cmp $ref $p; Check "CMP-07" ($r.code -ne 0 -and $r.out -match "nonfinite=[1-9]") $r.out

# CMP-08 incorrect token position (rename t0->t1)
$p = New-Dir "cmp08"; Copy-Item "$ref\*" $p
Move-Item "$p\t0_embed.bin" "$p\t1_embed.bin"
$r = Run-Cmp $ref $p; Check "CMP-08" ($r.code -ne 0 -and $r.out -match "MISSING") $r.out

# CMP-09 incorrect layer identity (rename l0->l1)
$p = New-Dir "cmp09"; Copy-Item "$ref\*" $p
Move-Item "$p\t0_l0_Q.bin" "$p\t0_l1_Q.bin"
$r = Run-Cmp $ref $p; Check "CMP-09" ($r.code -ne 0 -and $r.out -match "MISSING") $r.out

# CMP-10 identical logits -> KL ~ 0
$refL = New-Dir "cmp10_ref"; Write-F32 "$refL\logits.bin" @(1,2,3,4,5,6,7,8)
$pL = New-Dir "cmp10_prod"; Copy-Item "$refL\*" $pL
$r = Run-Cmp $refL $pL 3; Check "CMP-10" ($r.out -match "KL\(ref\|\|prod\)=0\.000000e\+00|argmax_agree=1") $r.out

# CMP-11 changed top logits -> argmax divergence
$pL = New-Dir "cmp11_prod"; Copy-Item "$refL\*" $pL
Write-F32 "$pL\logits.bin" @(1,2,3,4,5,6,99,8)  # index6=99 > index7=8 -> argmax 7->6
$r = Run-Cmp $refL $pL 3; Check "CMP-11" ($r.out -match "argmax_agree=0") $r.out

# CMP-12 known target distribution -> NLL/perplexity present
$r = Run-Cmp $refL $pL 0; Check "CMP-12" ($r.out -match "nll_ref=|ppl_ref=") $r.out

# CMP-13 zero-norm activation -> defined cosine
$refZ = New-Dir "cmp13_ref"; Write-F32 "$refZ\t0_embed.bin" @(0,0,0,0)
$pZ = New-Dir "cmp13_prod"; Copy-Item "$refZ\*" $pZ
$r = Run-Cmp $refZ $pZ; Check "CMP-13" ($r.out -match "cos=") $r.out

# CMP-14 multiple divergent ops -> earliest execution-order divergence
$p = New-Dir "cmp14"; Copy-Item "$ref\*" $p
Write-F32 "$p\t0_l0_attn_norm.bin" @(9,9,9,9)  # earliest (pos0 layer0 attn_norm rank1)
Write-F32 "$p\t2_l0_attn.bin" @(9,9,9,9)       # later
$r = Run-Cmp $ref $p
$first = ($r.out -split "`n" | Where-Object { $_ -match "first_divergence=" }) | Select-Object -First 1
Check "CMP-14" ($first -match "first_divergence=t0_l0_attn_norm") $first

# CMP-15 complete 32-token trace: generate 32 positions x 1 layer x ops, all compared
$ref32 = New-Dir "cmp15_ref"; $p32 = New-Dir "cmp15_prod"
for($t=0;$t -lt 32;$t++){
  foreach($op in @("embed","l0_attn_norm","l0_Q","l0_K","l0_V","l0_attn","l0_proj","l0_ff","l0_h")){
    $n = "t${t}_$op.bin"; Write-F32 "$ref32\$n" @(1,2,3,4); Copy-Item "$ref32\$n" "$p32\$n"
  }
}
$r = Run-Cmp $ref32 $p32
$sum = ($r.out -split "`n" | Where-Object { $_ -match "CMP_SUMMARY" }) | Select-Object -First 1
Check "CMP-15" ($r.code -eq 0 -and $sum -match "compared=288 within=288") $sum

Write-Output "CMP_FIXTURE_SUMMARY pass=$pass fail=$fail"
if($fail -eq 0){ Write-Output "COMPARATOR_FIXTURES_PASS" } else { Write-Output "COMPARATOR_FIXTURES_FAIL" }