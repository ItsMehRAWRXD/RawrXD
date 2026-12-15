# First valid CPU/GPU differential (batch 078), controlled single position.
# Production actcap (RAWRXD_ACT_POS=0) holds the DECODE position (token 27273),
# which is position 1 of the teacher-forced sequence [1, 27273]. We capture the
# reference at [1,27273] and align its position-1 records to the production labels.
$ErrorActionPreference = "Stop"
$refExe = "F:\rawrxd\build-r08\bf16_transformer_reference.exe"
$cmp = "F:\rawrxd\build-r08\activation_compare.exe"
$gguf = "E:\reap_prod\sources\tinyllama-original\tinyllama-original-bf16.gguf"
$man  = "E:\reap_prod\tinyllama\tinyllama.manifest.reap.json"
$base = "F:\rawrxd\build-r08\diff1"
Remove-Item -Recurse -Force $base -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path "$base\ref","$base\aligned","$base\prod" | Out-Null

# 1) Reference capture for [1, 27273]; position 1 == decode position.
$env:REF_CAPTURE = "$base\ref"
& $refExe $gguf $man "1,27273" | Out-Null
Remove-Item Env:REF_CAPTURE

# 2) Align reference position-1 records to production labels (t0), matching ops only.
$ops = @("attn_norm","Q","K","V","attn","proj","ff")
foreach($f in Get-ChildItem "$base\ref" -Filter "t1_l*_*.bin"){
  $name = $f.Name -replace '^t1_','t0_'
  $op = $f.BaseName -replace '^t1_l\d+_',''   # everything after l{L}_
  if($ops -contains $op){ Copy-Item $f.FullName "$base\aligned\$name" }
}
# 3) Production actcap -> prod dir (strip actcap_ prefix).
foreach($f in Get-ChildItem "F:\rawrxd\build-r08\actcap_prod" -Filter "actcap_*.bin"){
  Copy-Item $f.FullName "$base\prod\$($f.Name -replace '^actcap_','')"
}
Write-Output "aligned=$((Get-ChildItem "$base\aligned" -Filter *.bin).Count) prod=$((Get-ChildItem "$base\prod" -Filter *.bin).Count)"
# 4) Compare.
& $cmp "$base\aligned" "$base\prod" 1e-3 1e-3 27273
Write-Output "CMP_EXIT=$LASTEXITCODE"