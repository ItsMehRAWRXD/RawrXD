$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$out=Join-Path $root 'build_batch02_pure_clean'
New-Item -ItemType Directory -Force $out | Out-Null
$ml='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\ml64.exe'
$link='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\link.exe'
$dir=Join-Path $root 'genesis_import\Genesis_Batch02_workspace'
$mods=@('B016_identity','B017_change','B022_lines','B023_diagnostic','B024_edit','B025_counterexample','B026_skill','B027_transfer','B028_regression','B029_checkpoint','B030_acceptance')
foreach($m in $mods){& $ml /nologo /c /W3 /WX "/Fo$(Join-Path $out "$m.obj")" (Join-Path $dir "$m.asm"); if($LASTEXITCODE){throw "assemble $m"}}
& $ml /nologo /c /W3 /WX "/Fo$(Join-Path $out 'fixture.obj')" (Join-Path $PSScriptRoot 'genesis_batch02_pure_fixture.asm'); if($LASTEXITCODE){throw 'assemble fixture'}
$objs=Get-ChildItem $out -Filter '*.obj' | % FullName
& $link /NOLOGO /MACHINE:X64 /SUBSYSTEM:CONSOLE /ENTRY:mainCRTStartup /NODEFAULTLIB /INCREMENTAL:NO "/OUT:$(Join-Path $out 'genesis_batch02_pure_fixture.exe')" $objs 'C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\um\x64\kernel32.Lib'; if($LASTEXITCODE){throw 'link'}
& (Join-Path $out 'genesis_batch02_pure_fixture.exe'); exit $LASTEXITCODE
