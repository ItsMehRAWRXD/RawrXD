$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$ml = 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\ml64.exe'
if (!(Test-Path $ml)) { throw "ml64.exe not found: $ml" }
New-Item -ItemType Directory -Force obj | Out-Null
Get-ChildItem B*.asm | ForEach-Object {
  $out = Join-Path obj ($_.BaseName + '.obj')
  & $ml /nologo /c /W3 /WX "/Fo$out" $_.FullName
  if ($LASTEXITCODE -ne 0) { throw "Assembly failed: $_" }
}
