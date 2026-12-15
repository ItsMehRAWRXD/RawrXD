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
        $sections = [BitConverter]::ToUInt16($hdr,6)
        $characteristics = [BitConverter]::ToUInt16($hdr,22)
        if ($sections -lt 1 -or $sections -gt 96 -or
            ($characteristics -band 0x0002) -eq 0) {
            throw 'invalid sections or missing executable-image flag'
        }
        $optionalSize = [BitConverter]::ToUInt16($hdr,20)
        $minOptional = if ($Arch -eq 'x64') { 112 } else { 96 }
        $sectionStart = [long]$peOffset + 24 + [long]$optionalSize
        if ($optionalSize -lt $minOptional -or
            $sectionStart -gt $stream.Length - 40 * [long]$sections) {
            throw 'invalid optional header or section table extent'
        }
        $optional = [byte[]]::new($optionalSize)
        if ($stream.Read($optional,0,$optionalSize) -ne $optionalSize) {
            throw 'incomplete optional header'
        }
        $magic = [BitConverter]::ToUInt16($optional,0)
        $expectedMagic = if ($Arch -eq 'x64') { 0x20b } else { 0x10b }
        if ($magic -ne $expectedMagic) { throw 'wrong PE32/PE32+ optional header' }
        $entryRva = [BitConverter]::ToUInt32($optional,16)
        $imageSize = [BitConverter]::ToUInt32($optional,56)
        $subsystem = [BitConverter]::ToUInt16($optional,68)
        if ($imageSize -eq 0 -or $entryRva -eq 0 -or $entryRva -ge $imageSize -or
            $subsystem -notin @(2,3)) {
            throw 'invalid executable entry point, image size or subsystem'
        }
        $sectionTable = [byte[]]::new(40 * [int]$sections)
        if ($stream.Read($sectionTable,0,$sectionTable.Length) -ne $sectionTable.Length) {
            throw 'incomplete PE section table'
        }
        $backedSection = $false
        for ($s=0; $s -lt $sections; ++$s) {
            $off = $s*40
            $rawSize = [BitConverter]::ToUInt32($sectionTable,$off+16)
            $rawPtr = [BitConverter]::ToUInt32($sectionTable,$off+20)
            if ($rawSize -eq 0) { continue }
            if ($rawPtr -lt $sectionStart + 40 * $sections -or
                $rawPtr -gt $stream.Length - $rawSize) {
                throw 'PE section raw data out of bounds'
            }
            $backedSection = $true
        }
        if (-not $backedSection) { throw 'executable contains no file-backed section' }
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
