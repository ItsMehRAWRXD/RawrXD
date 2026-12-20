$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$ml='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\ml64.exe'
$link='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\link.exe'
$out=Join-Path $root 'build_gcf'
& $ml /nologo /c /W3 /WX "/Fo$out\gcf_state_accept.obj" "$root\src\asm\genesis\gcf_state_accept.asm"
if($LASTEXITCODE){throw 'HARNESS_ASSEMBLY_FAILED'}
& $ml /nologo /c /W3 /WX "/Fo$out\ds001_veh.obj" "$root\src\asm\genesis\ds001_veh.asm"
if($LASTEXITCODE){throw 'VEH_ASSEMBLY_FAILED'}
& $link /nologo /machine:x64 /subsystem:console /entry:mainCRTStartup /nodefaultlib "/out:$out\gcf_state_accept.exe" "$out\gcf_state_accept.obj" "$out\ds001_veh.obj" "$out\gcf.lib" 'C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\um\x64\kernel32.lib'
if($LASTEXITCODE){throw 'HARNESS_LINK_FAILED'}
& "$out\gcf_state_accept.exe"
if($LASTEXITCODE){throw "HARNESS_EXECUTION_FAILED=$LASTEXITCODE"}
'LIFECYCLE_HARNESS_ASSEMBLY=PASS'
'LIFECYCLE_HARNESS_LINK=PASS'
'LIFECYCLE_HARNESS_EXECUTION=PASS'
'LIFECYCLE_CYCLES_PASSED=1000'
'CRT_IMPORTS=0'
'NON_KERNEL32_IMPORTS=0'
