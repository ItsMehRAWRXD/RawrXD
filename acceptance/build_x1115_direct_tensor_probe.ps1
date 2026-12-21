$ErrorActionPreference='Stop'
$bat='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat'
$line='call "'+$bat+'" >nul && cl /nologo /O2 /EHsc /W4 /WX tools\x1115_direct_tensor_probe.cpp /Fe:generated\x1115-direct-tensor-probe.exe && generated\x1115-direct-tensor-probe.exe generated\x1112_retained\tinyllama.retained.gguf'
cmd.exe /d /s /c $line
if($LASTEXITCODE){throw "X1115_PROBE_FAILED=$LASTEXITCODE"}
