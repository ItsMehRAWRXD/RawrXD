$ErrorActionPreference='Stop'
$bat='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat'
$line='call "'+$bat+'" >nul && ml64 /nologo /c /W3 /WX /Fogenerated\x1111_re02.obj src\asm\x1111\x1111_re02.asm && cl /nologo /O2 /EHsc /W4 /WX tools\x1115_direct_tensor_probe.cpp generated\x1111_re02.obj /Fe:generated\x1115-direct-tensor-probe.exe && generated\x1115-direct-tensor-probe.exe generated\x1112_retained\tinyllama.retained.gguf'
cmd.exe /d /s /c $line
if($LASTEXITCODE){throw "X1115_PROBE_FAILED=$LASTEXITCODE"}
