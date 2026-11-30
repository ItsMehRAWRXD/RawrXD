@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
cd /d F:\rawrxd
cl /nologo /std:c++17 /EHsc /I src /I include /I src\deep2 /I . "F:\rawrxd\benchmarks\glm-4.7-flash-reap-20261125\verify\execution_receipt_test.cpp" /Fe:"F:\rawrxd\benchmarks\glm-4.7-flash-reap-20261125\verify\execution_receipt_test.exe" /link
exit /b %errorlevel%
