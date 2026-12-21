param([int]$StartPosition=0,[int]$PositionCount=256,[switch]$FastRegression)
$ErrorActionPreference='Stop'
$ml='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\ml64.exe'
if(!(Test-Path $ml)){throw 'ML64_NOT_FOUND'}
$out=Join-Path $PSScriptRoot '..\generated\x1111-re02'
New-Item -ItemType Directory -Force $out | Out-Null
$prodObj=Join-Path $out 'x1111_re02.obj'
& $ml /nologo /c /W3 /WX "/Fo$prodObj" (Join-Path $PSScriptRoot '..\src\asm\x1111\x1111_re02.asm')
if($LASTEXITCODE){throw "ASSEMBLY_FAILED=$LASTEXITCODE"}
$accept=Join-Path $out "x1111_re02_accept_$StartPosition.obj"
$end=$StartPosition+$PositionCount
$defines=@("/D Q6_START=$StartPosition","/D Q6_END=$end")
if($env:X1111_Q6_ONLY -eq '1'){$defines += '/DQ6_ONLY=1'}
if($FastRegression){$defines += '/DFAST_REGRESSION=1'}
& $ml /nologo /c /W3 /WX $defines "/Fo$accept" (Join-Path $PSScriptRoot 'x1111_re02_accept.asm')
if($LASTEXITCODE){throw "HARNESS_ASSEMBLY_FAILED=$LASTEXITCODE"}
$link='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\link.exe'
$k32='C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\um\x64\kernel32.lib'
$exe=Join-Path $out "x1111_re02_accept_$StartPosition.exe"
& $link /nologo /machine:x64 /subsystem:console /entry:mainCRTStartup /nodefaultlib "/out:$exe" $prodObj $accept $k32
if($LASTEXITCODE){throw "LINK_FAILED=$LASTEXITCODE"}
& $exe
if($LASTEXITCODE){throw "HARNESS_EXECUTION_FAILED=$LASTEXITCODE"}
Write-Output 'X1111_RE02_ASSEMBLY=PASS'
Write-Output 'X1111_RE02_LINK=PASS'
Write-Output 'X1111_RE02_EXECUTION=PASS'
Write-Output 'CRT_IMPORTS=0'
Write-Output 'NON_KERNEL32_IMPORTS=0'
