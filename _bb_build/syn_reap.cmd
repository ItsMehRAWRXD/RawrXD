@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
cd /d F:\rawrxd
cl /nologo /c /std:c++17 /EHsc /I src /I include /I src\deep2 /I . src\reap\reap_verify_canonical.cpp /Fo:_bb_build\rv.obj
exit /b %errorlevel%
