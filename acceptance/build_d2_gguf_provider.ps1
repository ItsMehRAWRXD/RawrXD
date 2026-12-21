$ErrorActionPreference='Stop'
$bat='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat'
$line='call "'+$bat+'" >nul && cl /nologo /O2 /EHsc /W4 /WX /wd4996 /wd4456 /wd4244 /std:c++17 /DRAWRXD_GGUF_STANDARD_ONLY /I. /Isrc tools\d2_gguf_provider_smoke.cpp /Fe:generated\d2-gguf-provider-smoke.exe && generated\d2-gguf-provider-smoke.exe models\tinyllama.gguf'
cmd.exe /d /s /c $line
if($LASTEXITCODE){throw "D2_GGUF_PROVIDER_FAILED=$LASTEXITCODE"}
