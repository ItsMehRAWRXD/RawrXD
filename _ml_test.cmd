@call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
cd /d F:\rawrxd\dist\native-toolchain-test
if "%RAWRXD_CANONICAL_OBJ%"=="" (
    echo RAWRXD_CANONICAL_OBJ is required
    exit /b 2
)
if not exist "%RAWRXD_CANONICAL_OBJ%" (
    echo Canonical object not found: %RAWRXD_CANONICAL_OBJ%
    exit /b 2
)
cl /nologo /EHsc /O2 /c /Fo native_multiline_test.obj "F:\rawrxd\tests\native_multiline_test.cpp"
if %ERRORLEVEL% neq 0 goto end
link /nologo /out:native_multiline_test.exe native_multiline_test.obj "%RAWRXD_CANONICAL_OBJ%" kernel32.lib
if %ERRORLEVEL% neq 0 goto end
native_multiline_test.exe
:end
