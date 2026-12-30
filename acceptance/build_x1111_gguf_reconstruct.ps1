$ErrorActionPreference='Stop'
$bat='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat'
New-Item -ItemType Directory -Force generated | Out-Null
$line='call "'+$bat+'" >nul && ml64 /nologo /c /W3 /WX /Fogenerated\x1111_re02.obj src\asm\x1111\x1111_re02.asm && cl /nologo /O2 /EHsc /W4 /WX tools\x1111_gguf_reconstruct.cpp generated\x1111_re02.obj /Fe:generated\x1111-gguf-reconstruct.exe && generated\x1111-gguf-reconstruct.exe models\tinyllama.gguf generated\tinyllama.x1111.reconstructed.gguf'
$run = @(cmd.exe /d /s /c $line 2>&1)
$run | ForEach-Object { $_ }
if($LASTEXITCODE){throw "GGUF_RECONSTRUCT_FAILED=$LASTEXITCODE"}
$m=@{}
foreach($lineOut in $run){if($lineOut -match '^([^=]+)=(.*)$'){$m[$Matches[1]]=$Matches[2]}}
$a=(Get-FileHash models\tinyllama.gguf -Algorithm SHA256).Hash
$b=(Get-FileHash generated\tinyllama.x1111.reconstructed.gguf -Algorithm SHA256).Hash
$parity=if($a -eq $b){'PASS'}else{'FAIL'}
"SOURCE_SHA256=$a"; "RESTORED_SHA256=$b"; "SHA256_PARITY=$parity"
@"
[GG09]
TRANSFORMED_WRITER=$($m['GG09_TRANSFORMED_WRITER'])
REAL_TENSOR_BLOCKS=$([int64]$m['REAL_F32_BLOCKS']+[int64]$m['REAL_Q4K_BLOCKS']+[int64]$m['REAL_Q6K_BLOCKS'])
F32_BLOCKS=$($m['REAL_F32_BLOCKS'])
Q4K_BLOCKS=$($m['REAL_Q4K_BLOCKS'])
Q6K_BLOCKS=$($m['REAL_Q6K_BLOCKS'])
TRANSFORMED_BYTES=$($m['TRANSFORMED_BYTES'])
SOURCE_BYTES=$((Get-Item models\tinyllama.gguf).Length)
RESTORED_BYTES=$($m['RESTORED_BYTES'])
FULL_BYTE_PARITY=$($m['FULL_BYTE_PARITY'])
SOURCE_SHA256=$a
RESTORED_SHA256=$b
SHA256_PARITY=$parity
LOSSY_TRANSFORMS=0
REQUANTIZATION=0
PRODUCTION_PROMOTE=0
"@ | Set-Content acceptance/x1111_gguf_reconstruct_receipt.ini -Encoding ascii
