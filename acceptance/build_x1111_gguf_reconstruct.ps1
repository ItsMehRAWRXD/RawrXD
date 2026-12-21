$ErrorActionPreference='Stop'
$bat='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat'
New-Item -ItemType Directory -Force generated | Out-Null
$line='call "'+$bat+'" >nul && cl /nologo /O2 /EHsc /W4 /WX tools\x1111_gguf_reconstruct.cpp /Fe:generated\x1111-gguf-reconstruct.exe && generated\x1111-gguf-reconstruct.exe models\tinyllama.gguf generated\tinyllama.x1111.reconstructed.gguf'
cmd.exe /d /s /c $line
if($LASTEXITCODE){throw "GGUF_RECONSTRUCT_FAILED=$LASTEXITCODE"}
$a=(Get-FileHash models\tinyllama.gguf -Algorithm SHA256).Hash
$b=(Get-FileHash generated\tinyllama.x1111.reconstructed.gguf -Algorithm SHA256).Hash
$parity=if($a -eq $b){'PASS'}else{'FAIL'}
"SOURCE_SHA256=$a"; "RESTORED_SHA256=$b"; "SHA256_PARITY=$parity"
