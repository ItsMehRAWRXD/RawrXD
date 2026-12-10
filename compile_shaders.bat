@echo off
REM ===========================================================================
REM  Compile GLSL shaders to SPIR-V.
REM
REM  The vertex and fragment stages are compiled with an explicit stage, which
REM  is required: a .glsl file with a single "main" is ambiguous to the
REM  compiler without it.
REM ===========================================================================
setlocal enabledelayedexpansion

set SHADER_DIR=%~dp0assets\shaders

if not exist "%VULKAN_SDK%\Bin\glslangValidator.exe" (
    echo ERROR: Vulkan SDK not found at %VULKAN_SDK%
    exit /b 1
)

set FAILED=0

echo Compiling shaders...

REM Surface shaders
"%VULKAN_SDK%\Bin\glslangValidator.exe" -V -S vert "%SHADER_DIR%\vert.glsl" -o "%SHADER_DIR%\vert.spv"
if errorlevel 1 (set FAILED=1) else (echo   vert.spv)

"%VULKAN_SDK%\Bin\glslangValidator.exe" -V -S frag "%SHADER_DIR%\frag.glsl" -o "%SHADER_DIR%\frag.spv"
if errorlevel 1 (set FAILED=1) else (echo   frag.spv)

REM Sky shaders
"%VULKAN_SDK%\Bin\glslangValidator.exe" -V -S vert "%SHADER_DIR%\sky.vert" -o "%SHADER_DIR%\sky.vert.spv"
if errorlevel 1 (set FAILED=1) else (echo   sky.vert.spv)

"%VULKAN_SDK%\Bin\glslangValidator.exe" -V -S frag "%SHADER_DIR%\sky.frag" -o "%SHADER_DIR%\sky.frag.spv"
if errorlevel 1 (set FAILED=1) else (echo   sky.frag.spv)

if "%FAILED%"=="1" (
    echo SHADER COMPILATION FAILED
    exit /b 1
)

echo Shaders compiled successfully.
exit /b 0
