$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
  $ml = 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\ml64.exe'
  if (!(Test-Path $ml)) { throw "ml64.exe not found: $ml" }
  New-Item -ItemType Directory -Force obj | Out-Null
  Get-ChildItem B*.asm | ForEach-Object {
    & $ml /nologo /c /W3 /WX "/Foobj/$($_.BaseName).obj" $_.FullName
    if ($LASTEXITCODE -ne 0) { throw "Assembly failed: $_" }
  }
} finally { Pop-Location }
