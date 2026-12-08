# Fixture-only parser regression; successful structural validation is NOT an execution certificate.
$ErrorActionPreference = 'Stop'
$hostExe = (Get-Process -Id $PID).Path
$checker = Join-Path $PSScriptRoot 'verify_native_binary.ps1'
$file = Join-Path ([IO.Path]::GetTempPath()) ('rawrxd-pe-contract-' + [guid]::NewGuid().ToString('N') + '.exe')
function CheckExit([int]$expected,[string]$label,[string]$arch='x64') {
    & $hostExe -NoProfile -File $checker -ExePath $file -Arch $arch 2>$null | Out-Null
    if ($LASTEXITCODE -ne $expected) { throw "$label : expected $expected got $LASTEXITCODE" }
}
try {
    [IO.File]::WriteAllBytes($file,[byte[]]@())
    CheckExit 3 'empty executable'
    $bytes = [byte[]]::new(512)
    [IO.File]::WriteAllBytes($file,$bytes)
    CheckExit 3 'missing MZ'
    $bytes[0] = 0x4d; $bytes[1] = 0x5a
    [Array]::Copy([BitConverter]::GetBytes([int]600),0,$bytes,0x3c,4)
    [IO.File]::WriteAllBytes($file,$bytes)
    CheckExit 3 'header beyond file'
    [Array]::Copy([BitConverter]::GetBytes([int]128),0,$bytes,0x3c,4)
    [IO.File]::WriteAllBytes($file,$bytes)
    CheckExit 3 'missing PE signature'
    $bytes[128]=0x50; $bytes[129]=0x45
    [Array]::Copy([BitConverter]::GetBytes([uint16]0x8664),0,$bytes,132,2)
    [Array]::Copy([BitConverter]::GetBytes([uint16]1),0,$bytes,134,2) # one section
    [Array]::Copy([BitConverter]::GetBytes([uint16]0xf0),0,$bytes,148,2)
    [Array]::Copy([BitConverter]::GetBytes([uint16]2),0,$bytes,150,2) # executable-image flag
    [Array]::Copy([BitConverter]::GetBytes([uint16]0x20b),0,$bytes,152,2)
    [Array]::Copy([BitConverter]::GetBytes([uint32]0x1000),0,$bytes,168,4) # entry RVA
    [Array]::Copy([BitConverter]::GetBytes([uint32]0x2000),0,$bytes,208,4) # image size
    [Array]::Copy([BitConverter]::GetBytes([uint16]2),0,$bytes,220,2) # Windows GUI
    [Array]::Copy([BitConverter]::GetBytes([uint32]64),0,$bytes,408,4) # section raw size
    [Array]::Copy([BitConverter]::GetBytes([uint32]448),0,$bytes,412,4) # raw data offset
    [IO.File]::WriteAllBytes($file,$bytes)
    CheckExit 0 'structurally valid x64 PE fixture'
    CheckExit 3 'x64 executable rejected as Win32' 'Win32'
    [Array]::Copy([BitConverter]::GetBytes([uint16]0),0,$bytes,150,2)
    [IO.File]::WriteAllBytes($file,$bytes)
    CheckExit 3 'non-executable image flag rejected'
    [Array]::Copy([BitConverter]::GetBytes([uint16]2),0,$bytes,150,2)
    [Array]::Copy([BitConverter]::GetBytes([uint16]0),0,$bytes,134,2)
    [IO.File]::WriteAllBytes($file,$bytes)
    CheckExit 3 'zero sections rejected'
    [Array]::Copy([BitConverter]::GetBytes([uint16]1),0,$bytes,134,2)
    [Array]::Copy([BitConverter]::GetBytes([uint32]510),0,$bytes,412,4)
    [IO.File]::WriteAllBytes($file,$bytes)
    CheckExit 3 'out-of-file section rejected'
    [Array]::Copy([BitConverter]::GetBytes([uint32]448),0,$bytes,412,4)
    [Array]::Copy([BitConverter]::GetBytes([uint32]0),0,$bytes,168,4)
    [IO.File]::WriteAllBytes($file,$bytes)
    CheckExit 3 'empty entry point rejected'
    [Array]::Copy([BitConverter]::GetBytes([uint32]0x1000),0,$bytes,168,4)
    $bytes[152] = 0; $bytes[153] = 0
    [IO.File]::WriteAllBytes($file,$bytes)
    CheckExit 3 'malformed optional header'
    Write-Host 'NATIVE_PE_VALIDATION_ASSERTIONS=11'
    exit 0
} finally {
    Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
}
