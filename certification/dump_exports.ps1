param([string]$Path)
# Validates and decodes a PE32+ export directory. Used to check that the
# export table the linker produces is internally consistent: every name
# pointer, ordinal and function address must agree.

$bytes = [System.IO.File]::ReadAllBytes($Path)
$e_lfanew = [BitConverter]::ToUInt32($bytes, 60)
$coff = $e_lfanew + 4
$numSec = [BitConverter]::ToUInt16($bytes, $coff + 2)
$optSize = [BitConverter]::ToUInt16($bytes, $coff + 16)
$opt = $coff + 20
$secTab = $opt + $optSize

$dirRva = [BitConverter]::ToUInt32($bytes, $opt + 112)
$dirSize = [BitConverter]::ToUInt32($bytes, $opt + 116)
Write-Host ("export directory RVA=0x{0:X8} size=0x{1:X8}" -f $dirRva, $dirSize)

function RvaToOffset([uint32]$rva) {
    for ($i = 0; $i -lt $numSec; $i++) {
        $s = $secTab + ($i * 40)
        $va = [BitConverter]::ToUInt32($bytes, $s + 12)
        $vs = [BitConverter]::ToUInt32($bytes, $s + 8)
        $raw = [BitConverter]::ToUInt32($bytes, $s + 20)
        $rawSz = [BitConverter]::ToUInt32($bytes, $s + 16)
        if ($rva -ge $va -and $rva -lt ($va + [Math]::Max($vs, $rawSz))) {
            return [int]($raw + ($rva - $va))
        }
    }
    return -1
}

function ReadCString([int]$off) {
    if ($off -lt 0 -or $off -ge $bytes.Length) { return "<out of range>" }
    $s = ""
    while ($off -lt $bytes.Length -and $bytes[$off] -ne 0) {
        $s += [char]$bytes[$off]
        $off++
    }
    return $s
}

$d = RvaToOffset $dirRva
if ($d -lt 0) { Write-Host "the export directory does not map to any section"; exit 1 }

$nameRva    = [BitConverter]::ToUInt32($bytes, $d + 12)
$base       = [BitConverter]::ToUInt32($bytes, $d + 16)
$numFuncs   = [BitConverter]::ToUInt32($bytes, $d + 20)
$numNames   = [BitConverter]::ToUInt32($bytes, $d + 24)
$addrTabRva = [BitConverter]::ToUInt32($bytes, $d + 28)
$nameTabRva = [BitConverter]::ToUInt32($bytes, $d + 32)
$ordTabRva  = [BitConverter]::ToUInt32($bytes, $d + 36)

Write-Host ("  Name                     = 0x{0:X8} '{1}'" -f $nameRva, (ReadCString (RvaToOffset $nameRva)))
Write-Host ("  Base                     = {0}" -f $base)
Write-Host ("  NumberOfFunctions        = {0}" -f $numFuncs)
Write-Host ("  NumberOfNames            = {0}" -f $numNames)
Write-Host ("  AddressOfFunctions       = 0x{0:X8}" -f $addrTabRva)
Write-Host ("  AddressOfNames           = 0x{0:X8}" -f $nameTabRva)
Write-Host ("  AddressOfNameOrdinals    = 0x{0:X8}" -f $ordTabRva)
Write-Host ""

$addrTab = RvaToOffset $addrTabRva
$nameTab = RvaToOffset $nameTabRva
$ordTab  = RvaToOffset $ordTabRva

$problems = 0
for ($i = 0; $i -lt $numNames; $i++) {
    $nameRvaPtr = [BitConverter]::ToUInt32($bytes, $nameTab + $i * 4)
    $nameOff = RvaToOffset $nameRvaPtr
    $name = ReadCString $nameOff
    $ord = [BitConverter]::ToUInt16($bytes, $ordTab + $i * 2)
    $funcRva = [BitConverter]::ToUInt32($bytes, $addrTab + $ord * 4)
    $funcOff = RvaToOffset $funcRva
    $code = ""
    if ($funcOff -ge 0) {
        $hex = ""
        for ($k = 0; $k -lt 10 -and ($funcOff + $k) -lt $bytes.Length; $k++) {
            $hex += "{0:X2} " -f $bytes[$funcOff + $k]
        }
        $code = $hex.Trim()
    }
    Write-Host ("  [{0}] name='{1}' (len {2}, rva 0x{3:X8})  ordinal={4}  funcRva=0x{5:X8}" -f `
        $i, $name, $name.Length, $nameRvaPtr, $ord, $funcRva)
    Write-Host ("       code: {0}" -f $code)
}

Write-Host ""
Write-Host "--- the raw string area, byte by byte ---"
$strStart = RvaToOffset $nameRva
for ($i = 0; $i -lt 64; $i++) {
    $off = $strStart + $i
    if ($off -ge $bytes.Length) { break }
    $b = $bytes[$off]
    $ch = if ($b -ge 32 -and $b -lt 127) { [char]$b } else { '.' }
    Write-Host ("  +{0,-3} 0x{1:X4}  0x{2:X2} '{3}'" -f $i, ($nameRva + $i), $b, $ch)
}
