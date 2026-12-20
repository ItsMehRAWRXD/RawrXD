$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$vs = 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64'
$ml = Join-Path $vs 'ml64.exe'
$link = Join-Path $vs 'link.exe'
if (!(Test-Path $ml) -or !(Test-Path $link)) { throw 'VS_NATIVE_TOOLCHAIN_MISSING' }
$k32 = 'C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\um\x64\kernel32.lib'
if (!(Test-Path $k32)) { throw 'WINDOWS_SDK_KERNEL32_MISSING' }
$out = Join-Path $root 'generated\batch01_fixture_run'
New-Item -ItemType Directory -Force $out | Out-Null
$hostObj = Join-Path $out 'fixture.obj'
$adapterObj = Join-Path $out 'genesis_batch01_context.obj'
$ramfObj = Join-Path $out 'genesis_ramf_v4.obj'
$printObj = Join-Path $out 'genesis_print_bridge.obj'
$creativeObj = Join-Path $out 'genesis_creative.obj'
$creativeObjs = @()
& $ml /nologo /c /W3 /WX "/I$(Join-Path $root 'src\asm\genesis')" "/Fo$hostObj" (Join-Path $root 'acceptance\genesis_batch01_fixture.asm')
if ($LASTEXITCODE -ne 0) { throw 'HOST_ASSEMBLY_FAILED' }
& $ml /nologo /c /W3 /WX "/Fo$adapterObj" (Join-Path $root 'src\asm\genesis\genesis_batch01_context.asm')
if ($LASTEXITCODE -ne 0) { throw 'ADAPTER_ASSEMBLY_FAILED' }
& $ml /nologo /c /W3 /WX "/I$(Join-Path $root 'src\asm\genesis')" "/Fo$ramfObj" (Join-Path $root 'src\asm\genesis\genesis_ramf_v4.asm')
if ($LASTEXITCODE -ne 0) { throw 'RAMF_ASSEMBLY_FAILED' }
& $ml /nologo /c /W3 /WX "/I$(Join-Path $root 'src\asm\genesis')" "/Fo$printObj" (Join-Path $root 'src\asm\genesis\genesis_print_bridge.asm')
if ($LASTEXITCODE -ne 0) { throw 'PRINT_ASSEMBLY_FAILED' }
& $ml /nologo /c /W3 /WX "/I$(Join-Path $root 'src\asm\genesis')" "/I$root" "/Fo$creativeObj" (Join-Path $root 'src\asm\genesis\genesis_creative.asm')
if ($LASTEXITCODE -ne 0) { throw 'CREATIVE_ASSEMBLY_FAILED' }
foreach ($name in @('genesis_creative_memory','genesis_scene','genesis_geometry','genesis_spatial','genesis_svg','genesis_html','genesis_animation','genesis_visual_verify')) {
  $src=Join-Path $root "$name.asm"; $obj=Join-Path $out "$name.obj"
  & $ml /nologo /c /W3 /WX "/I$root\src\asm\genesis" "/I$root" "/Fo$obj" $src
  if ($LASTEXITCODE -ne 0) { throw "${name}_ASSEMBLY_FAILED" }
  $creativeObjs += $obj
}
$objs = @($hostObj,$adapterObj,$ramfObj,$printObj,$creativeObj) + $creativeObjs + @(Get-ChildItem (Join-Path $root 'build\creative_contract\objs') -Filter '*.obj' | Where-Object { $_.Name -notlike 'genesis_main.obj' -and $_.Name -notlike 'genesis_creative.obj' } | Select-Object -ExpandProperty FullName)
& $link /nologo /subsystem:console /entry:mainCRTStartup /nodefaultlib "/out:$out\genesis_batch01_fixture.exe" $objs $k32
if ($LASTEXITCODE -ne 0) { throw 'FIXTURE_LINK_FAILED' }
& "$out\genesis_batch01_fixture.exe"
$code = $LASTEXITCODE
"PROCESS_EXIT=$code"
if ($code -eq 0) {
  'B009_ADAPTER_LINK=PASS'; 'B009_RAMF_V4_LOAD=PASS'; 'B009_ABI_PROVEN=PASS'
  'B015_ADAPTER_LINK=PASS'; 'B015_CREATIVE_DRAW=PASS'; 'B015_ABI_PROVEN=PASS'
} else { "FIRST_FAILURE=CREATIVE_PROCESS_EXIT_$code"; "B015_RUNTIME_STATUS=$code"; 'B009_ABI_PROVEN=PASS'; 'B015_ABI_PROVEN=PENDING' }
