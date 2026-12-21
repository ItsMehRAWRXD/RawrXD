$ErrorActionPreference='Stop'
$bat='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat'
$line='call "'+$bat+'" >nul && cl /nologo /O2 /EHsc tools\x1111_q6_real.cpp /Fe:generated\x1111-q6-real.exe && generated\x1111-q6-real.exe'
cmd.exe /d /s /c $line
if($LASTEXITCODE){throw "Q6_REAL_FAILED=$LASTEXITCODE"}
