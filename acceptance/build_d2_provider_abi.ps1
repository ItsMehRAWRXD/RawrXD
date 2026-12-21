$ErrorActionPreference='Stop'
$bat='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat'
$line='call "'+$bat+'" >nul && cl /nologo /O2 /EHsc /W4 /WX /std:c++17 tools\d2_provider_abi_smoke.cpp /Fe:generated\d2-provider-abi-smoke.exe && generated\d2-provider-abi-smoke.exe'
cmd.exe /d /s /c $line
if($LASTEXITCODE){throw "D2_PROVIDER_ABI_FAILED=$LASTEXITCODE"}
