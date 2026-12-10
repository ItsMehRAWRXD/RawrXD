@echo off
setlocal
where ml64.exe >nul 2>nul || (echo ERROR: run from x64 Native Tools Command Prompt & exit /b 1)
where link.exe >nul 2>nul || (echo ERROR: link.exe unavailable & exit /b 1)
if not exist build_hardened mkdir build_hardened
ml64 /nologo /c /Fo"build_hardened\RawrXD_TextEditorGUI_hardened.obj" "RawrXD_TextEditorGUI_hardened.asm" || exit /b 1
ml64 /nologo /c /Fo"build_hardened\RawrXD_TextEditorStandalone.obj" "RawrXD_TextEditorStandalone.asm" || exit /b 1
link /nologo /SUBSYSTEM:WINDOWS /ENTRY:main /MACHINE:X64 /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /CETCOMPAT /GUARD:CF /OUT:"build_hardened\RawrXD_TextEditorGUI_hardened.exe" "build_hardened\RawrXD_TextEditorGUI_hardened.obj" "build_hardened\RawrXD_TextEditorStandalone.obj" user32.lib kernel32.lib gdi32.lib || exit /b 1
echo Built build_hardened\RawrXD_TextEditorGUI_hardened.exe
