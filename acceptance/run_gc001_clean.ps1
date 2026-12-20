param(
    [string]$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path,
    [string]$Build = (Join-Path $Root 'build_gc001_clean_script')
)

$ErrorActionPreference = 'Stop'
$ml = 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\ml64.exe'
$link = 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\link.exe'
$kernel32 = 'C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\um\x64\kernel32.Lib'
$modules = @(
    'genesis_conversation', 'genesis_conversation_accept', 'genesis_core',
    'genesis_persist', 'genesis_query_certify', 'genesis_runtime',
    'genesis_exec_graph', 'genesis_curriculum', 'genesis_csr_ramf',
    'genesis_cognition', 'genesis_creative_dispatch', 'genesis_creative',
    'genesis_scene', 'genesis_geometry', 'genesis_spatial', 'genesis_svg',
    'genesis_html', 'genesis_animation', 'genesis_visual_verify',
    'genesis_creative_memory', 'genesis_synthesis', 'genesis_flash_runtime',
    'genesis_materialize'
)

New-Item -ItemType Directory -Force -Path $Build | Out-Null
foreach ($module in $modules) {
    $source = Join-Path $Root "$module.asm"
    if (-not (Test-Path -LiteralPath $source)) { throw "Missing Genesis source: $source" }
    & $ml /c /nologo /W3 /WX /I$Root /Fo(Join-Path $Build "$module.obj") $source
    if ($LASTEXITCODE -ne 0) { throw "MASM failed: $module" }
}

$objects = Get-ChildItem -LiteralPath $Build -Filter '*.obj' | ForEach-Object FullName
$exe = Join-Path $Build 'genesis_conv_accept.exe'
$map = Join-Path $Build 'genesis_conv_accept.map'
& $link /NOLOGO /MACHINE:X64 /SUBSYSTEM:CONSOLE /ENTRY:mainCRTStartup /NODEFAULTLIB /INCREMENTAL:NO "/MAP:$map" "/OUT:$exe" $objects $kernel32
if ($LASTEXITCODE -ne 0) { throw 'Link failed' }

& $exe
$runtimeExit = $LASTEXITCODE
Write-Output "GC001_CLEAN_BUILD=PASS"
Write-Output "GC001_RUNTIME_EXIT=$runtimeExit"
if ($runtimeExit -ne 0) { exit $runtimeExit }
