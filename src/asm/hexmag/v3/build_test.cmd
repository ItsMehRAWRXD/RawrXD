@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
if errorlevel 1 (echo VCVARS_FAILED & exit /b 1)

set "DIR=%~dp0"
cd /d "%DIR%"

echo === Assembling V3 ===
ml64 /nologo /c /W3 /WX /Fohexmag_moe_v3.obj hexmag_moe.asm
if errorlevel 1 (echo ML64_FAILED & exit /b 1)
echo ML64_OK

echo === Compiling GGUF reader ===
cl /nologo /O2 /W3 /WX /D_CRT_SECURE_NO_WARNINGS /EHsc /c /Fogguf_reader.obj gguf_reader.cpp
if errorlevel 1 (echo CL_GGUF_FAILED & exit /b 1)
echo CL_GGUF_OK

echo === Compiling test harness ===
cl /nologo /O2 /W3 /WX /D_CRT_SECURE_NO_WARNINGS /EHsc /c /Fotest_v3.obj test_v3.cpp
if errorlevel 1 (echo CL_TEST_FAILED & exit /b 1)
echo CL_TEST_OK

echo === Linking ===
link /nologo /machine:x64 /out:test_v3.exe test_v3.obj gguf_reader.obj hexmag_moe_v3.obj
if errorlevel 1 (echo LINK_FAILED & exit /b 1)
echo LINK_OK

echo === Running acceptance ===
test_v3.exe
if errorlevel 1 (echo TEST_FAILED & exit /b 1)
echo TEST_OK
