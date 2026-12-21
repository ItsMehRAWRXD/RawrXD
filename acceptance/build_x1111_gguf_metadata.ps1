$ErrorActionPreference='Stop'
$bat='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat'
$line='call "'+$bat+'" >nul && cl /nologo /O2 /EHsc- /GR- /GS- /c tools\x1111_gguf_metadata.cpp /Fo:generated\x1111-gguf-metadata\x1111_gguf_metadata.obj && link /nologo /machine:x64 /subsystem:console /entry:mainCRTStartup /nodefaultlib /out:generated\x1111-gguf-metadata\x1111_gguf_metadata.exe generated\x1111-gguf-metadata\x1111_gguf_metadata.obj kernel32.lib'
New-Item -ItemType Directory -Force generated/x1111-gguf-metadata | Out-Null
cmd.exe /d /s /c $line
if($LASTEXITCODE){throw "BUILD_FAILED=$LASTEXITCODE"}
& generated/x1111-gguf-metadata/x1111_gguf_metadata.exe
if($LASTEXITCODE){throw "EXECUTION_FAILED=$LASTEXITCODE"}
