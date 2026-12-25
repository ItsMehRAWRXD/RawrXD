$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$out=Join-Path $root 'build_batch01_fixture_clean'
New-Item -ItemType Directory -Force $out | Out-Null
Remove-Item -LiteralPath (Join-Path $out '*.obj') -ErrorAction SilentlyContinue
$ml='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\ml64.exe'
$link='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\link.exe'
$mods=@('genesis_runtime','genesis_persist','genesis_ramf_v4','genesis_creative','genesis_creative_dispatch','genesis_core','genesis_csr_ramf','genesis_query_certify','genesis_conversation','genesis_learn','genesis_synthesis','genesis_flash_runtime','genesis_materialize','genesis_print_bridge','genesis_generation','genesis_creative_property','genesis_scene','genesis_creative_memory','genesis_geometry','genesis_spatial','genesis_svg','genesis_html','genesis_animation','genesis_visual_verify')
foreach($m in $mods){$s=Join-Path $root "src\asm\genesis\$m.asm"; if(!(Test-Path $s)){$s=Join-Path $root "$m.asm"}; & $ml /c /nologo /W3 /WX /I(Join-Path $root 'src\asm\genesis') /I$root /Fo(Join-Path $out "$m.obj") $s; if($LASTEXITCODE){throw "assemble $m"}}
foreach($s in @('B009_restore.asm','B015_creative_replacement.asm')){& $ml /c /nologo /W3 /WX /I(Join-Path $root 'src\asm\genesis') /I(Join-Path $root 'genesis_import\Genesis_All_10_Batches\Genesis_Batch01_candidates') /Fo(Join-Path $out ($s -replace '\.asm$','.obj')) (Join-Path $root "genesis_import\Genesis_All_10_Batches\Genesis_Batch01_candidates\$s"); if($LASTEXITCODE){throw "assemble $s"}}
& $ml /c /nologo /W3 /WX /I(Join-Path $root 'src\asm\genesis') /I$root /Fo(Join-Path $out 'fixture.obj') (Join-Path $PSScriptRoot 'genesis_batch01_fixture.asm'); if($LASTEXITCODE){throw 'assemble fixture'}
$objs=Get-ChildItem $out -Filter '*.obj' | % FullName
& $link /NOLOGO /MACHINE:X64 /SUBSYSTEM:CONSOLE /ENTRY:mainCRTStartup /NODEFAULTLIB /INCREMENTAL:NO "/OUT:$(Join-Path $out 'genesis_batch01_fixture.exe')" $objs 'C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\um\x64\kernel32.Lib'; if($LASTEXITCODE){throw 'link'}
& (Join-Path $out 'genesis_batch01_fixture.exe'); exit $LASTEXITCODE
