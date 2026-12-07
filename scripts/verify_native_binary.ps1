# Verify a real native Windows PE binary, never a resolution-only fixture.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$ExePath,
    [ValidateSet('x64','Win32')][string]$Arch = 'x64'
)
$ErrorActionPreference = 'Stop'
try {
    if (-not (Test-Path -LiteralPath $ExePath -PathType Leaf)) { throw 'native binary missing' }
    $item = Get-Item -LiteralPath $ExePath
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -lt 512) {
        throw 'empty, truncated or redirected native executable'
    }
    $stream = [IO.File]::Open($item.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        $dos = [byte[]]::new(64)
        if ($stream.Read($dos,0,64) -ne 64 -or $dos[0] -ne 0x4d -or $dos[1] -ne 0x5a) {
            throw 'missing DOS MZ header'
        }
        $peOffset = [BitConverter]::ToInt32($dos,0x3c)
        if ($peOffset -lt 64 -or $peOffset -gt $stream.Length - 24) {
            throw 'invalid PE header offset'
        }
        [void]$stream.Seek($peOffset,[IO.SeekOrigin]::Begin)
        $hdr = [byte[]]::new(24)
        if ($stream.Read($hdr,0,24) -ne 24 -or $hdr[0] -ne 0x50 -or
            $hdr[1] -ne 0x45 -or $hdr[2] -ne 0 -or $hdr[3] -ne 0) {
            throw 'invalid PE signature'
        }
        $machine = [BitConverter]::ToUInt16($hdr,4)
        $expected = if ($Arch -eq 'x64') { 0x8664 } else { 0x014c }
        if ($machine -ne $expected) { throw "PE machine mismatch: $machine expected $expected" }
        $optionalSize = [BitConverter]::ToUInt16($hdr,20)
        if ($optionalSize -lt 2 -or $peOffset + 24 + $optionalSize -gt $stream.Length) {
            throw 'invalid optional-header extent'
        }
        $magicBytes = [byte[]]::new(2)
        if ($stream.Read($magicBytes,0,2) -ne 2) { throw 'missing optional header' }
        $magic = [BitConverter]::ToUInt16($magicBytes,0)
        $expectedMagic = if ($Arch -eq 'x64') { 0x20b } else { 0x10b }
        if ($magic -ne $expectedMagic) { throw 'wrong PE32/PE32+ optional header' }
    } finally { $stream.Dispose() }
    $hash = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash
    Write-Host "RAWRXD_NATIVE_BINARY_PATH=$($item.FullName)"
    Write-Host "RAWRXD_NATIVE_BINARY_BYTES=$($item.Length)"
    Write-Host "RAWRXD_NATIVE_BINARY_SHA256=$hash"
    Write-Host 'RAWRXD_NATIVE_BINARY=PASS'
    exit 0
} catch {
    [Console]::Error.WriteLine("RAWRXD_NATIVE_BINARY=FAIL : $($_.Exception.Message)")
    exit 3
}
