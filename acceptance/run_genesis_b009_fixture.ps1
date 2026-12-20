$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$vs='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64'
$ml=Join-Path $vs 'ml64.exe'; $link=Join-Path $vs 'link.exe'
$k32='C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\um\x64\kernel32.lib'
$out=Join-Path $root 'generated\b009_fixture_run'; New-Item -ItemType Directory -Force $out | Out-Null
$hostObj=Join-Path $out 'b009.obj'; $adapter=Join-Path $out 'adapter.obj'; $ramf=Join-Path $out 'ramf.obj'; $print=Join-Path $out 'print.obj'
& $ml /nologo /c /W3 /WX "/I$root\src\asm\genesis" "/Fo$hostObj" (Join-Path $root 'acceptance\genesis_b009_fixture.asm'); if($LASTEXITCODE){throw 'B009_HOST_ASSEMBLY_FAILED'}
& $ml /nologo /c /W3 /WX "/I$root\src\asm\genesis" "/Fo$adapter" (Join-Path $root 'src\asm\genesis\genesis_b009_adapter.asm'); if($LASTEXITCODE){throw 'ADAPTER_ASSEMBLY_FAILED'}
& $ml /nologo /c /W3 /WX "/I$root\src\asm\genesis" "/Fo$ramf" (Join-Path $root 'src\asm\genesis\genesis_ramf_v4.asm'); if($LASTEXITCODE){throw 'RAMF_ASSEMBLY_FAILED'}
& $ml /nologo /c /W3 /WX "/I$root\src\asm\genesis" "/Fo$print" (Join-Path $root 'src\asm\genesis\genesis_print_bridge.asm'); if($LASTEXITCODE){throw 'PRINT_ASSEMBLY_FAILED'}
$objs=@($hostObj,$adapter,$ramf,$print)+(Get-ChildItem (Join-Path $root 'build\creative_contract\objs') -Filter '*.obj' | Where-Object Name -NotLike 'genesis_main.obj' | Select-Object -ExpandProperty FullName)
& $link /nologo /subsystem:console /entry:mainCRTStartup /nodefaultlib "/out:$out\b009.exe" $objs $k32; if($LASTEXITCODE){throw 'B009_LINK_FAILED'}
& "$out\b009.exe"; $code=$LASTEXITCODE; "PROCESS_EXIT=$code"; if($code -eq 0){'B009_CREATE=PASS';'B009_RAMF_V4_SAVE=PASS';'B009_RAMF_V4_LOAD=PASS';'B009_DIRECT_INVOKE=PASS';'B009_TEARDOWN=PASS';'B009_ABI_PROVEN=PASS'}else{"FIRST_FAILURE=STAGE_CODE_$code";'B009_ABI_PROVEN=PENDING'}
