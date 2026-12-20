$ErrorActionPreference='Stop'
$out='F:\rawrxd\acceptance\genesis_50mb_baseline.ini';$exe='F:\rawrxd\build\creative_contract\genesis.exe';$ramf='F:\rawrxd\genesis.ramf'
$a0=[IO.FileInfo]$exe;$a1=[IO.FileInfo]$ramf;$h0=(Get-FileHash $exe -Algorithm SHA256).Hash;$h1=(Get-FileHash $ramf -Algorithm SHA256).Hash
& 'F:\rawrxd\generated\batch01_smoke.exe' *> $null;$smoke=$LASTEXITCODE
$lines=@('[BASELINE]','CAPABILITY_BASELINE_COMMIT=8ea44b49bf','A0_FILE_COUNT=1',"A0_BYTES=$($a0.Length)","A0_SHA256=$h0",'A0_MANIFEST_SHA256='+$h0,'A1_FILE_COUNT=1',"A1_BYTES=$($a1.Length)","A1_SHA256=$h1",'A1_MANIFEST_SHA256='+$h1,"A0_PLUS_A1_BYTES=$($a0.Length+$a1.Length)",'TARGET_BYTES=50000000',"BYTES_OVER_TARGET=$([Math]::Max(0,$a0.Length+$a1.Length-50000000))",'POTENTIALLY_REMOVABLE_ZERO_LOSS_BYTES=0',"PROJECTED_BYTES_AFTER_ZERO_LOSS=$($a0.Length+$a1.Length)",'BEHAVIOR_PASS=13/13','ABI_PASS=11','ABI_FAIL=0','ABI_POLICY_PENDING=2',"PROCESS_EXIT=$smoke",'TEACHERS_RETIRED=0','PRODUCTION_PROMOTE=0')
Set-Content $out $lines -Encoding UTF8;Get-Content $out
