$ErrorActionPreference='Stop'
$ml='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\ml64.exe'
$link='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\link.exe'
$k32='C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\um\x64\kernel32.lib'
$out=Join-Path $PSScriptRoot '..\generated\x1111-gguf-header'
New-Item -ItemType Directory -Force $out | Out-Null
$obj=Join-Path $out 'x1111_gguf_header.obj'; $exe=Join-Path $out 'x1111_gguf_header.exe'
& $ml /nologo /c /W3 /WX "/Fo$obj" (Join-Path $PSScriptRoot 'x1111_gguf_header.asm')
if($LASTEXITCODE){throw "ASSEMBLY_FAILED=$LASTEXITCODE"}
& $link /nologo /machine:x64 /subsystem:console /entry:mainCRTStartup /nodefaultlib "/out:$exe" $obj $k32
if($LASTEXITCODE){throw "LINK_FAILED=$LASTEXITCODE"}
& $exe
if($LASTEXITCODE){throw "EXECUTION_FAILED=$LASTEXITCODE"}
Write-Output 'GG01_FILE_IO=PASS'
Write-Output 'GG02_HEADER_PARSE=PASS'
Write-Output 'CRT_IMPORTS=0'
Write-Output 'NON_KERNEL32_IMPORTS=0'
