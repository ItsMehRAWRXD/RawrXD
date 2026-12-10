$bytes = [System.IO.File]::ReadAllBytes('G:\VSC0de\certification\NATIVE_EXE_CERT.exe')
Write-Host ("File size: {0} (0x{0:X})" -f $bytes.Length)
Write-Host ""

# .idata section data starts at file offset 0x400
# Import directory at RVA 0x2000 maps to file offset 0x400
$importOffset = 0x400
Write-Host ("Import directory data starting at file offset 0x{0:X}" -f $importOffset)
Write-Host ""

for ($i = 0; $i -lt 80; $i += 16) {
    $hex = ''
    $asc = ''
    for ($j = 0; $j -lt 16; $j++) {
        $pos = $importOffset + $i + $j
        if ($pos -lt $bytes.Length) {
            $hex += ("{0:X2} " -f $bytes[$pos])
            $c = [char]$bytes[$pos]
            if ($c -match '[ -~]') { $asc += $c } else { $asc += '.' }
        } else {
            $hex += '   '
            $asc += ' '
        }
    }
    Write-Host ("{0:X8}: {1}  {2}" -f ($importOffset + $i), $hex, $asc)
}

# Try parsing as import descriptors
Write-Host ""
Write-Host ("Attempting import descriptor parse at offset 0x{0:X}" -f $importOffset)
[BitConverter]::ToUInt32($bytes, $importOffset)
