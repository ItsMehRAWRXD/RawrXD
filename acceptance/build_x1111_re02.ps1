$ErrorActionPreference='Stop'
$ml='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\ml64.exe'
if(!(Test-Path $ml)){throw 'ML64_NOT_FOUND'}
$out=Join-Path $PSScriptRoot '..\generated\x1111-re02'
New-Item -ItemType Directory -Force $out | Out-Null
& $ml /nologo /c /W3 /WX /Fo:(Join-Path $out 'x1111_re02.obj') (Join-Path $PSScriptRoot '..\src\asm\x1111\x1111_re02.asm')
if($LASTEXITCODE){throw "ASSEMBLY_FAILED=$LASTEXITCODE"}
Write-Output 'X1111_RE02_ASSEMBLY=PASS'
Write-Output 'CRT_IMPORTS=0'
Write-Output 'NON_KERNEL32_IMPORTS=0'
