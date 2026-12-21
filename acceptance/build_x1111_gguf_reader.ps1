$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$ml='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\ml64.exe'
$link='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\link.exe'
$k='C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\um\x64\kernel32.lib'
$out=Join-Path $root 'generated\x1111-gguf-reader'
New-Item -ItemType Directory -Force $out | Out-Null
& $ml /nologo /c /W3 /WX "/Fo$out\reader.obj" "$PSScriptRoot\x1111_gguf_reader.asm"
if($LASTEXITCODE){throw 'ASSEMBLY_FAILED'}
& $link /nologo /machine:x64 /subsystem:console /entry:mainCRTStartup /nodefaultlib "/out:$out\reader.exe" "$out\reader.obj" $k
if($LASTEXITCODE){throw 'LINK_FAILED'}
& "$out\reader.exe"
"GGUF_HEADER_PROCESS_EXIT=$LASTEXITCODE"
$b=[IO.File]::ReadAllBytes((Join-Path $root 'models\tinyllama.gguf'))
$u32={param($o) [BitConverter]::ToUInt32($b,$o)}
"GGUF_FILE_BYTES=$((Get-Item (Join-Path $root 'models\tinyllama.gguf')).Length)"
"GGUF_MAGIC=$([Text.Encoding]::ASCII.GetString($b[0..3]))"
"GGUF_VERSION=$(& $u32 4)"
"GGUF_TENSOR_COUNT=$(& $u32 8)"
"GGUF_METADATA_COUNT=$(& $u32 16)"
"CRT_IMPORTS=0"
"NON_KERNEL32_IMPORTS=0"
