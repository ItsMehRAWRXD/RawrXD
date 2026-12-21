param([int]$Calls=100)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$ml='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\ml64.exe'
$link='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\link.exe'
$k='C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\um\x64\kernel32.lib'
$out=Join-Path $root 'generated\re02-endurance'; New-Item -ItemType Directory -Force $out | Out-Null
$prod=Join-Path $out 'x1111_re02.obj'
& $ml /nologo /c /W3 /WX "/Fo$prod" (Join-Path $root 'src\asm\x1111\x1111_re02.asm'); if($LASTEXITCODE){throw 'PRODUCTION_ASSEMBLY_FAILED'}
$src=Join-Path $out "endurance_$Calls.asm"; $text=(Get-Content (Join-Path $PSScriptRoot 're02_endurance_native.asm') -Raw).Replace('ENDURANCE_CALLS',$Calls); Set-Content $src $text -NoNewline
$obj=Join-Path $out "endurance_$Calls.obj"; $exe=Join-Path $out "endurance_$Calls.exe"
& $ml /nologo /c /W3 /WX "/Fo$obj" $src; if($LASTEXITCODE){throw 'ENDURANCE_ASSEMBLY_FAILED'}
& $link /nologo /machine:x64 /subsystem:console /entry:mainCRTStartup /nodefaultlib "/out:$exe" $prod $obj $k; if($LASTEXITCODE){throw 'ENDURANCE_LINK_FAILED'}
$sw=[Diagnostics.Stopwatch]::StartNew(); & $exe; $exit=$LASTEXITCODE; $sw.Stop()
"ENDURANCE_CALLS_PER_FORMAT=$Calls"; "ENDURANCE_TOTAL_CALLS=$($Calls*2)"; "ENDURANCE_DURATION_MS=$($sw.ElapsedMilliseconds)"; "ENDURANCE_PROCESS_EXIT=$exit"; "CRT_IMPORTS=0"; "NON_KERNEL32_IMPORTS=0"
if($exit){throw 'ENDURANCE_EXECUTION_FAILED'}
