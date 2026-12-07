@echo off
setlocal
rem Restore the documented GUI launch entry point. Never select a console tool.
set "ROOT=%~dp0"
set "IDE=%ROOT%build_native\bin\Release\RawrXD-Win32IDE-Native-Ext.exe"
if not exist "%IDE%" set "IDE=%ROOT%build_native\bin\Release\RawrXD-Win32IDE-Native.exe"
if not exist "%IDE%" set "IDE=%ROOT%build_native\bin\Release\RawrXD-Win32IDE.exe"
if not exist "%IDE%" set "IDE=%ROOT%build_native\bin\RawrXD-Win32IDE-Native-Ext.exe"
if not exist "%IDE%" set "IDE=%ROOT%build_native\bin\RawrXD-Win32IDE-Native.exe"
if not exist "%IDE%" set "IDE=%ROOT%build_native\bin\RawrXD-Win32IDE.exe"
if not exist "%IDE%" set "IDE=%ROOT%build_native\bin-msvc\Release\RawrXD-Win32IDE-Native-Ext.exe"
if not exist "%IDE%" set "IDE=%ROOT%build_native\bin-msvc\Release\RawrXD-Win32IDE-Native.exe"
if not exist "%IDE%" set "IDE=%ROOT%build_native\bin-msvc\Release\RawrXD-Win32IDE.exe"
if not exist "%IDE%" set "IDE=%ROOT%build_native\bin-clang\Release\RawrXD-Win32IDE-Native-Ext.exe"
if not exist "%IDE%" set "IDE=%ROOT%build_native\bin-clang\Release\RawrXD-Win32IDE-Native.exe"
if not exist "%IDE%" set "IDE=%ROOT%build_native\bin-clang\Release\RawrXD-Win32IDE.exe"
if not exist "%IDE%" set "IDE=%ROOT%build_native\bin-msvc\RawrXD-Win32IDE-Native-Ext.exe"
if not exist "%IDE%" set "IDE=%ROOT%build_native\bin-msvc\RawrXD-Win32IDE-Native.exe"
if not exist "%IDE%" set "IDE=%ROOT%build_native\bin-msvc\RawrXD-Win32IDE.exe"
if not exist "%IDE%" set "IDE=%ROOT%build_native\bin-clang\RawrXD-Win32IDE-Native-Ext.exe"
if not exist "%IDE%" set "IDE=%ROOT%build_native\bin-clang\RawrXD-Win32IDE-Native.exe"
if not exist "%IDE%" set "IDE=%ROOT%build_native\bin-clang\RawrXD-Win32IDE.exe"
if not exist "%IDE%" set "IDE=%ROOT%build_crashfix_verify\bin\Release\RawrXD-Win32IDE-Native.exe"
if not exist "%IDE%" set "IDE=%ROOT%build_crashfix_verify\bin\RawrXD-Win32IDE-Native.exe"
if not exist "%IDE%" set "IDE=%ROOT%build_ide\bin\RawrXD-Win32IDE.exe"
if not exist "%IDE%" set "IDE=%ROOT%build_ide\Release\RawrXD-Win32IDE.exe"
if not exist "%IDE%" set "IDE=%ROOT%build_ide\bin\Release\RawrXD-Win32IDE.exe"
if not exist "%IDE%" set "IDE=%ROOT%build_ide\bin\Release\RawrXD-Win32IDE-Native.exe"
if not exist "%IDE%" set "IDE=%ROOT%build\bin\Release\RawrXD-Win32IDE-Native.exe"
if not exist "%IDE%" set "IDE=%ROOT%build\bin\RawrXD-Win32IDE-Native.exe"
if not exist "%IDE%" set "IDE=%ROOT%build\bin\Release\RawrXD-Win32IDE.exe"
if not exist "%IDE%" (
    echo RawrXD Win32 GUI executable not found. Build the native IDE first. 1>&2
    exit /b 2
)
pushd "%ROOT%" || exit /b 3
"%IDE%" %*
set "RC=%ERRORLEVEL%"
popd
exit /b %RC%
