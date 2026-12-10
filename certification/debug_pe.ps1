$bytes = [System.IO.File]::ReadAllBytes('G:\VSC0de\certification\NATIVE_EXE_CERT.exe')
Write-Host ("File size: {0}" -f $bytes.Length)
Write-Host ("First 512 bytes (hex):")
for ($i = 0; $i -lt 512; $i += 16) {
    $hex = ''
    $asc = ''
    for ($j = 0; $j -lt 16; $j++) {
        if ($i + $j -lt $bytes.Length) {
            $hex += ("{0:X2} " -f $bytes[$i+$j])
            $c = [char]$bytes[$i+$j]
            if ($c -match '[ -~]') { $asc += $c } else { $asc += '.' }
        } else {
            $hex += '   '
            $asc += ' '
        }
    }
    Write-Host ("{0:X8}: {1}  {2}" -f $i, $hex, $asc)
}

# Find e_lfanew
$e_lfanew = [BitConverter]::ToUInt32($bytes, 60)
Write-Host ("e_lfanew = 0x{0:X8}" -f $e_lfanew)

# Section table offset
$secOffset = $e_lfanew + 4 + 20 + 240  # PE sig + COFF + optional header (240 for PE32+)
Write-Host ("Section table offset: 0x{0:X8}" -f $secOffset)

# Number of sections
$numberOfSections = [BitConverter]::ToUInt16($bytes, $e_lfanew + 4 + 2)
Write-Host ("Number of sections: {0}" -f $numberOfSections)

# Dump section table
for ($i = 0; $i -lt $numberOfSections; $i++) {
    $sOffset = $secOffset + ($i * 40)
    Write-Host ("Section {0} at offset 0x{1:X8}" -f $i, $sOffset)
    $nameBytes = New-Object byte[] 8
    [Array]::Copy($bytes, $sOffset, $nameBytes, 0, 8)
    $name = [System.Text.Encoding]::ASCII.GetString($nameBytes).Trim([char]0)
    Write-Host ("  Name: '{0}'" -f $name)
    $virtualSize = [BitConverter]::ToUInt32($bytes, $sOffset + 8)
    $virtualAddress = [BitConverter]::ToUInt32($bytes, $sOffset + 12)
    $sizeOfRawData = [BitConverter]::ToUInt32($bytes, $sOffset + 16)
    $pointerToRawData = [BitConverter]::ToUInt32($bytes, $sOffset + 20)
    $characteristics = [BitConverter]::ToUInt32($bytes, $sOffset + 36)
    Write-Host ("  VirtualSize=0x{0:X8} VirtualAddress=0x{1:X8}" -f $virtualSize, $virtualAddress)
    Write-Host ("  SizeOfRawData=0x{0:X8} PointerToRawData=0x{1:X8}" -f $sizeOfRawData, $pointerToRawData)
    Write-Host ("  Characteristics=0x{0:X8}" -f $characteristics)
}

# Data directories offset
$ddOffset = $e_lfanew + 4 + 20 + 116
Write-Host ("Data directories offset: 0x{0:X8}" -f $ddOffset)
$numDirs = [BitConverter]::ToUInt32($bytes, $e_lfanew + 4 + 20 + 112)
Write-Host ("Number of RVA and sizes: {0}" -f $numDirs)

for ($i = 0; $i -lt [Math]::Min($numDirs, 16); $i++) {
    $dirOffset = $ddOffset + ($i * 8)
    $dirRva = [BitConverter]::ToUInt32($bytes, $dirOffset)
    $dirSize = [BitConverter]::ToUInt32($bytes, $dirOffset + 4)
    $dirNames = @("Export", "Import", "Resource", "Exception", "Security", "BaseReloc", "Debug", "Architecture", "GlobalPtr", "TLS", "LoadConfig", "BoundImport", "IAT", "DelayImport", "COMDescriptor", "Reserved")
    $name = if ($i -lt $dirNames.Length) { $dirNames[$i] } else { "Dir{0}" -f $i }
    if ($dirRva -ne 0 -or $dirSize -ne 0) {
        Write-Host ("  DataDir[{0}] {1}: RVA=0x{2:X8} Size=0x{3:X8}" -f $i, $name, $dirRva, $dirSize)
    }
}

# Optional header fields
$optOffset = $e_lfanew + 4 + 20
$magic = [BitConverter]::ToUInt16($bytes, $optOffset)
Write-Host ("Optional header magic: 0x{0:X4}" -f $magic)
$addressOfEntryPoint = [BitConverter]::ToUInt32($bytes, $optOffset + 16)
$imageBase = [BitConverter]::ToUInt64($bytes, $optOffset + 24)
$sectionAlignment = [BitConverter]::ToUInt32($bytes, $optOffset + 32)
$fileAlignment = [BitConverter]::ToUInt32($bytes, $optOffset + 36)
$sizeOfImage = [BitConverter]::ToUInt32($bytes, $optOffset + 40)
$sizeOfHeaders = [BitConverter]::ToUInt32($bytes, $optOffset + 44)
Write-Host ("EntryPoint=0x{0:X8} ImageBase=0x{1:X16}" -f $addressOfEntryPoint, $imageBase)
Write-Host ("SectionAlignment=0x{0:X8} FileAlignment=0x{1:X8}" -f $sectionAlignment, $fileAlignment)
Write-Host ("SizeOfImage=0x{0:X8} SizeOfHeaders=0x{1:X8}" -f $sizeOfImage, $sizeOfHeaders)
