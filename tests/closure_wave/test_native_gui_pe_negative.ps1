#requires -Version 5.1
# Real PE byte fixtures exercise the shipping native executable verifier.
# No mock shell command or fabricated GUI process is accepted as proof.
$ErrorActionPreference = 'Stop'
$gate = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../scripts/verify_native_binary.ps1'))
$launcher = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../scripts/closure/verify_original_launcher_gui.ps1'))
$tokens = $null
$parseErrors = $null
[void][Management.Automation.Language.Parser]::ParseFile($gate, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -ne 0) { throw "Native binary verifier failed to parse: $($parseErrors[0].Message)" }
[void][Management.Automation.Language.Parser]::ParseFile($launcher, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -ne 0) { throw "Original launcher failed to parse: $($parseErrors[0].Message)" }
if (-not ([IO.File]::ReadAllText($launcher).Contains('-Arch $Arch -RequireGui'))) {
    throw 'Original launcher does not require GUI admission'
}
$hostExe = (Get-Process -Id $PID).Path
$root = Join-Path ([IO.Path]::GetTempPath()) ('rawrxd-pe-negative-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($root)
$path = Join-Path $root 'RawrXD-Win32IDE-Native.exe'
function Fixture {
    $data = [byte[]]::new(1024)
    $data[0] = 0x4d; $data[1] = 0x5a
    [BitConverter]::GetBytes([uint32]128).CopyTo($data,0x3c)
    $data[128] = 0x50; $data[129] = 0x45
    [BitConverter]::GetBytes([uint16]0x8664).CopyTo($data,132)
    [BitConverter]::GetBytes([uint16]1).CopyTo($data,134)
    [BitConverter]::GetBytes([uint16]240).CopyTo($data,148)
    [BitConverter]::GetBytes([uint16]2).CopyTo($data,150)
    [BitConverter]::GetBytes([uint16]0x20b).CopyTo($data,152)
    [BitConverter]::GetBytes([uint32]0x1000).CopyTo($data,168)
    [BitConverter]::GetBytes([uint32]0x2000).CopyTo($data,208)
    [BitConverter]::GetBytes([uint16]2).CopyTo($data,220)
    $section = 128+24+240
    [BitConverter]::GetBytes([uint32]512).CopyTo($data,$section+8)
    [BitConverter]::GetBytes([uint32]0x1000).CopyTo($data,$section+12)
    [BitConverter]::GetBytes([uint32]512).CopyTo($data,$section+16)
    [BitConverter]::GetBytes([uint32]512).CopyTo($data,$section+20)
    [BitConverter]::GetBytes([uint32]0x60000020).CopyTo($data,$section+36)
    return $data
}
function Invoke-Gate([byte[]]$bytes, [bool]$expectSuccess, [switch]$requireGui) {
    [IO.File]::WriteAllBytes($path,$bytes)
    $argsForChild = @('-NoLogo','-NoProfile','-ExecutionPolicy','Bypass','-File',$gate,'-ExePath',$path,'-Arch','x64')
    if ($requireGui) { $argsForChild += '-RequireGui' }
    $output = @(& $hostExe @argsForChild 2>$null)
    $code = $LASTEXITCODE
    if ($expectSuccess) {
        if ($code -ne 0 -or -not ($output -match 'RAWRXD_NATIVE_BINARY=PASS')) {
            throw "PE fixture should pass, exit=$code output=$($output -join ' ')"
        }
    } else {
        if ($code -eq 0 -or $output -match 'RAWRXD_NATIVE_BINARY=PASS') {
            throw 'Invalid PE fixture was accepted'
        }
    }
}
try {
    $valid = Fixture
    Invoke-Gate $valid $true -requireGui
    $console = Fixture
    [BitConverter]::GetBytes([uint16]3).CopyTo($console,220)
    Invoke-Gate $console $true
    Invoke-Gate $console $false -requireGui
    $dll = Fixture
    [BitConverter]::GetBytes([uint16]0x2002).CopyTo($dll,150)
    Invoke-Gate $dll $false -requireGui
    $wrongMachine = Fixture
    [BitConverter]::GetBytes([uint16]0x014c).CopyTo($wrongMachine,132)
    Invoke-Gate $wrongMachine $false -requireGui
    $missingExecutableFlag = Fixture
    [BitConverter]::GetBytes([uint16]0).CopyTo($missingExecutableFlag,150)
    Invoke-Gate $missingExecutableFlag $false -requireGui
    $missingCodeSectionFlag = Fixture
    [BitConverter]::GetBytes([uint32]0x40000040).CopyTo($missingCodeSectionFlag,428)
    Invoke-Gate $missingCodeSectionFlag $false -requireGui
    $unmappedEntry = Fixture
    [BitConverter]::GetBytes([uint32]0x1800).CopyTo($unmappedEntry,168)
    Invoke-Gate $unmappedEntry $false -requireGui
    $sectionOutsideImage = Fixture
    [BitConverter]::GetBytes([uint32]0x1800).CopyTo($sectionOutsideImage,400)
    Invoke-Gate $sectionOutsideImage $false -requireGui
    $truncated = Fixture
    Invoke-Gate ([byte[]]$truncated[0..400]) $false -requireGui
    Write-Output 'NATIVE_GUI_PE_NEGATIVE=PASS'
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
