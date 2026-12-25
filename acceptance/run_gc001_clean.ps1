param(
    [string]$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path,
    [string]$Build = (Join-Path $Root 'build_gc001_clean_script')
)

$ErrorActionPreference = 'Stop'
$ml = 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\ml64.exe'
$link = 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\link.exe'
$kernel32 = 'C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\um\x64\kernel32.Lib'
# Authoritative GC001 manifest (explicit, no wildcards). Canonical engine modules
# live in src\asm\genesis; conversation-layer modules live at root when no
# canonical equivalent exists. Do not add root test harnesses (genesis_cognition).
$canonical = Join-Path $Root 'src\asm\genesis'
$manifest = @(
    @{ n='genesis_runtime';             p=(Join-Path $canonical 'genesis_runtime.asm') },
    @{ n='genesis_core';                p=(Join-Path $canonical 'genesis_core.asm') },
    @{ n='genesis_learn';               p=(Join-Path $canonical 'genesis_learn.asm') },
    @{ n='genesis_persist';             p=(Join-Path $canonical 'genesis_persist.asm') },
    @{ n='genesis_generation';          p=(Join-Path $canonical 'genesis_generation.asm') },
    @{ n='genesis_csr_ramf';            p=(Join-Path $canonical 'genesis_csr_ramf.asm') },
    @{ n='genesis_query_certify';       p=(Join-Path $canonical 'genesis_query_certify.asm') },
    @{ n='genesis_exec_graph';          p=(Join-Path $canonical 'genesis_exec_graph.asm') },
    @{ n='genesis_curriculum';          p=(Join-Path $canonical 'genesis_curriculum.asm') },
    @{ n='genesis_creative';            p=(Join-Path $canonical 'genesis_creative.asm') },
    @{ n='genesis_creative_memory';     p=(Join-Path $Root 'genesis_creative_memory.asm') },
    @{ n='genesis_scene';               p=(Join-Path $Root 'genesis_scene.asm') },
    @{ n='genesis_geometry';            p=(Join-Path $Root 'genesis_geometry.asm') },
    @{ n='genesis_spatial';             p=(Join-Path $Root 'genesis_spatial.asm') },
    @{ n='genesis_svg';                 p=(Join-Path $Root 'genesis_svg.asm') },
    @{ n='genesis_html';                p=(Join-Path $Root 'genesis_html.asm') },
    @{ n='genesis_animation';           p=(Join-Path $Root 'genesis_animation.asm') },
    @{ n='genesis_visual_verify';       p=(Join-Path $Root 'genesis_visual_verify.asm') },
    @{ n='genesis_materialize';         p=(Join-Path $Root 'genesis_materialize.asm') },
    @{ n='genesis_synthesis';           p=(Join-Path $Root 'genesis_synthesis.asm') },
    @{ n='genesis_flash_runtime';       p=(Join-Path $Root 'genesis_flash_runtime.asm') },
    @{ n='genesis_conversation';        p=(Join-Path $Root 'genesis_conversation.asm') },
    @{ n='genesis_conversation_accept'; p=(Join-Path $Root 'genesis_conversation_accept.asm') },
    @{ n='genesis_veh_diag';            p=(Join-Path $Root 'genesis_veh_diag.asm') }
)

New-Item -ItemType Directory -Force -Path $Build | Out-Null
Get-ChildItem -LiteralPath $Build -Filter '*.obj' -File -ErrorAction SilentlyContinue | Remove-Item -Force
$manifest | ForEach-Object { "{0}`t{1}" -f $_.n,$_.p } | Set-Content -LiteralPath (Join-Path $Build 'manifest.tsv') -Encoding ASCII
foreach ($m in $manifest) {
    if (-not (Test-Path -LiteralPath $m.p)) { throw "Missing Genesis source: $($m.p)" }
    & $ml /c /nologo /W3 /WX /I$Root /I$canonical /Fo(Join-Path $Build "$($m.n).obj") $m.p
    if ($LASTEXITCODE -ne 0) { throw "MASM failed: $($m.n) ($($m.p))" }
}

$vehSource = Join-Path $Root 'genesis_veh_diag.asm'
& $ml /c /nologo /W3 /WX /I$Root /Fo(Join-Path $Build 'genesis_veh_diag.obj') $vehSource
if ($LASTEXITCODE -ne 0) { throw 'MASM failed: genesis_veh_diag' }

$objects = Get-ChildItem -LiteralPath $Build -Filter '*.obj' | ForEach-Object FullName
$exe = Join-Path $Build 'genesis_conv_accept.exe'
$map = Join-Path $Build 'genesis_conv_accept.map'
& $link /NOLOGO /MACHINE:X64 /LARGEADDRESSAWARE:NO /SUBSYSTEM:CONSOLE /ENTRY:mainCRTStartup /NODEFAULTLIB /INCREMENTAL:NO "/MAP:$map" "/OUT:$exe" $objects $kernel32
if ($LASTEXITCODE -ne 0) { throw 'Link failed' }

& $exe
$runtimeExit = $LASTEXITCODE
Write-Output "GC001_CLEAN_BUILD=PASS"
Write-Output "GC001_RUNTIME_EXIT=$runtimeExit"
if ($runtimeExit -ne 0) { exit $runtimeExit }
