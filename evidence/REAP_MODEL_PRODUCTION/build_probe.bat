@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d F:\rawrxd
cl /nologo /std:c++17 /O2 /EHsc /MD /I include /I src /I 3rdparty\ggml\include evidence\REAP_MODEL_PRODUCTION\probe_manifest.cpp /Fo:build-r08\asan\ /Fe:build-r08\asan\probe_manifest.exe
echo BUILD_EXIT=%ERRORLEVEL%