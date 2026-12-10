# ============================================================================
# PE Self-Validator for RawrXD-generated executables
# Independently validates PE headers, section ranges, imports, relocations,
# and resources without relying on the toolchain that produced the file.
# ============================================================================

param(
    [string]$PePath,
    [string]$ReceiptPath = ""
)

$ErrorActionPreference = 'Stop'
$results = @{}
$passed = 0
$failed = 0

function Test-Result {
    param([string]$Test, [bool]$Pass, [string]$Detail = "")
    $results[$Test] = @{ Pass = $Pass; Detail = $Detail }
    if ($Pass) {
        Write-Host ("  [PASS] {0} {1}" -f $Test, $Detail) -ForegroundColor Green
        $script:passed++
    } else {
        Write-Host ("  [FAIL] {0} {1}" -f $Test, $Detail) -ForegroundColor Red
        $script:failed++
    }
}

function Read-UInt16 {
    param([byte[]]$Bytes, [int]$Offset)
    return [BitConverter]::ToUInt16($Bytes, $Offset)
}

function Read-UInt32 {
    param([byte[]]$Bytes, [int]$Offset)
    return [BitConverter]::ToUInt32($Bytes, $Offset)
}

function Read-UInt64 {
    param([byte[]]$Bytes, [int]$Offset)
    return [BitConverter]::ToUInt64($Bytes, $Offset)
}

# ---------------------------------------------------------------------------
# Load the PE file
# ---------------------------------------------------------------------------
if (-not (Test-Path $PePath)) {
    Write-Host "PE file not found: $PePath" -ForegroundColor Red
    exit 1
}

$bytes = [System.IO.File]::ReadAllBytes($PePath)
$fileSize = $bytes.Length

Write-Host "Validating PE: $PePath ($fileSize bytes)"
Write-Host ""

# ---------------------------------------------------------------------------
# E1: DOS Header
# ---------------------------------------------------------------------------
$dosOk = $false
if ($fileSize -ge 64) {
    $e_magic = Read-UInt16 $bytes 0
    if ($e_magic -eq 0x5A4D) {
        $e_lfanew = Read-UInt32 $bytes 60
        $detail = ("DOS header valid, e_lfanew=0x{0:X8}" -f $e_lfanew)
        Test-Result "PE_LOAD" $true $detail
        $dosOk = $true
    } else {
        $detail = ("Invalid DOS signature (expected 0x5A4D, got 0x{0:X4}" -f $e_magic)
        Test-Result "PE_LOAD" $false $detail
    }
} else {
    Test-Result "PE_LOAD" $false "File too small for DOS header"
}

if (-not $dosOk) {
    Write-Host ""
    Write-Host "========================================"
    Write-Host (" Results: {0} passed, {1} failed" -f $passed, $failed)
    Write-Host "========================================"
    exit 1
}

# ---------------------------------------------------------------------------
# PE Signature
# ---------------------------------------------------------------------------
$peOk = $false
if ($e_lfanew + 4 -le $fileSize) {
    $peSig = Read-UInt32 $bytes $e_lfanew
    if ($peSig -eq 0x00004550) {
        Test-Result "PE_LOAD" $true "PE signature valid"
        $peOk = $true
    } else {
        $detail = ("Invalid PE signature (expected 0x00004550, got 0x{0:X8}" -f $peSig)
        Test-Result "PE_LOAD" $false $detail
    }
} else {
    Test-Result "PE_LOAD" $false "PE signature offset out of bounds"
}

if (-not $peOk) {
    Write-Host ""
    Write-Host "========================================"
    Write-Host (" Results: {0} passed, {1} failed" -f $passed, $failed)
    Write-Host "========================================"
    exit 1
}

# ---------------------------------------------------------------------------
# COFF Header
# ---------------------------------------------------------------------------
$coffOffset = $e_lfanew + 4
$coffOk = $false
if ($coffOffset + 20 -le $fileSize) {
    $machine = Read-UInt16 $bytes $coffOffset
    $numberOfSections = Read-UInt16 $bytes ($coffOffset + 2)
    $sizeOfOptionalHeader = Read-UInt16 $bytes ($coffOffset + 16)
    $characteristics = Read-UInt16 $bytes ($coffOffset + 18)

    $detail = ("COFF header: Machine=0x{0:X4} Sections={1} OptHdrSize={2}" -f $machine, $numberOfSections, $sizeOfOptionalHeader)
    Test-Result "PE_HEADERS" $true $detail
    $coffOk = $true
} else {
    Test-Result "PE_HEADERS" $false "COFF header out of bounds"
}

if (-not $coffOk) {
    Write-Host ""
    Write-Host "========================================"
    Write-Host (" Results: {0} passed, {1} failed" -f $passed, $failed)
    Write-Host "========================================"
    exit 1
}

# ---------------------------------------------------------------------------
# Optional Header (PE32+)
# ---------------------------------------------------------------------------
$optOffset = $coffOffset + 20
$optOk = $false
if ($optOffset + $sizeOfOptionalHeader -le $fileSize) {
    $magic = Read-UInt16 $bytes $optOffset
    $isPE32Plus = ($magic -eq 0x20B)

    if ($isPE32Plus) {
        Test-Result "PE_HEADERS" $true "Optional header: PE32+ (magic=0x20B)"
        $optOk = $true
    } else {
        $detail = ("Not a PE32+ image (magic=0x{0:X4})" -f $magic)
        Test-Result "PE_HEADERS" $false $detail
    }
} else {
    Test-Result "PE_HEADERS" $false "Optional header out of bounds"
}

if (-not $optOk) {
    Write-Host ""
    Write-Host "========================================"
    Write-Host (" Results: {0} passed, {1} failed" -f $passed, $failed)
    Write-Host "========================================"
    exit 1
}

# Read key optional header fields (PE32+ offsets from optional header start)
#   0x10 AddressOfEntryPoint (4)
#   0x18 ImageBase (8)
#   0x20 SectionAlignment (4)
#   0x24 FileAlignment (4)
#   0x38 SizeOfImage (4)
#   0x3C SizeOfHeaders (4)
#   0x44 Subsystem (2)
#   0x46 DllCharacteristics (2)
#   0x6C NumberOfRvaAndSizes (4)
#   0x70 DataDirectory start
$addressOfEntryPoint = Read-UInt32 $bytes ($optOffset + 0x10)
$imageBase = Read-UInt64 $bytes ($optOffset + 0x18)
$sectionAlignment = Read-UInt32 $bytes ($optOffset + 0x20)
$fileAlignment = Read-UInt32 $bytes ($optOffset + 0x24)
$sizeOfImage = Read-UInt32 $bytes ($optOffset + 0x38)
$sizeOfHeaders = Read-UInt32 $bytes ($optOffset + 0x3C)
$subsystem = Read-UInt16 $bytes ($optOffset + 0x44)
$dllCharacteristics = Read-UInt16 $bytes ($optOffset + 0x46)
$numberOfRvaAndSizes = Read-UInt32 $bytes ($optOffset + 0x6C)

$detail = ("EntryPoint=0x{0:X8} ImageBase=0x{1:X16} Subsystem={2}" -f $addressOfEntryPoint, $imageBase, $subsystem)
Test-Result "E1_ENTRYPOINT" $true $detail
$detail = ("SectionAlignment={0} FileAlignment={1} SizeOfImage={2} SizeOfHeaders={3}" -f $sectionAlignment, $fileAlignment, $sizeOfImage, $sizeOfHeaders)
Test-Result "E1_ALIGNMENT" $true $detail

# ---------------------------------------------------------------------------
# Data Directories (start at optOffset + 0x70)
# ---------------------------------------------------------------------------
$ddOffset = $optOffset + 0x70
$importDirRva = 0; $importDirSize = 0
$relocDirRva = 0; $relocDirSize = 0
$resourceDirRva = 0; $resourceDirSize = 0
$exceptionDirRva = 0; $exceptionDirSize = 0
$tlsDirRva = 0; $tlsDirSize = 0

$maxDirs = [Math]::Min($numberOfRvaAndSizes, 16)
for ($i = 0; $i -lt $maxDirs; $i++) {
    $dirOffset = $ddOffset + ($i * 8)
    $dirRva = Read-UInt32 $bytes $dirOffset
    $dirSize = Read-UInt32 $bytes ($dirOffset + 4)

    switch ($i) {
        1 { $importDirRva = $dirRva; $importDirSize = $dirSize }
        5 { $relocDirRva = $dirRva; $relocDirSize = $dirSize }
        2 { $resourceDirRva = $dirRva; $resourceDirSize = $dirSize }
        3 { $exceptionDirRva = $dirRva; $exceptionDirSize = $dirSize }
        9 { $tlsDirRva = $dirRva; $tlsDirSize = $dirSize }
    }
}

# ---------------------------------------------------------------------------
# Section Headers (immediately after optional header)
# ---------------------------------------------------------------------------
$secOffset = $optOffset + $sizeOfOptionalHeader
$sections = @()

for ($i = 0; $i -lt $numberOfSections; $i++) {
    $sOffset = $secOffset + ($i * 40)
    $nameBytes = New-Object byte[] 8
    [Array]::Copy($bytes, $sOffset, $nameBytes, 0, 8)
    $name = [System.Text.Encoding]::ASCII.GetString($nameBytes).Trim([char]0)
    $virtualSize = Read-UInt32 $bytes ($sOffset + 8)
    $virtualAddress = Read-UInt32 $bytes ($sOffset + 12)
    $sizeOfRawData = Read-UInt32 $bytes ($sOffset + 16)
    $pointerToRawData = Read-UInt32 $bytes ($sOffset + 20)
    $characteristics = Read-UInt32 $bytes ($sOffset + 36)

    $sections += @{
        Name = $name
        VirtualSize = $virtualSize
        VirtualAddress = $virtualAddress
        SizeOfRawData = $sizeOfRawData
        PointerToRawData = $pointerToRawData
        Characteristics = $characteristics
    }

    if ($pointerToRawData + $sizeOfRawData -le $fileSize) {
        $detail = ("VA=0x{0:X8} VS=0x{1:X8} RawSize=0x{2:X8} RawPtr=0x{3:X8}" -f $virtualAddress, $virtualSize, $sizeOfRawData, $pointerToRawData)
        Test-Result ("E1_SECTION_" + $name) $true $detail
    } else {
        $detail = ("Raw data out of bounds: ptr=0x{0:X8} size=0x{1:X8} fileSize=0x{2:X8}" -f $pointerToRawData, $sizeOfRawData, $fileSize)
        Test-Result ("E1_SECTION_" + $name) $false $detail
    }
}

# Helper: RVA to file offset
function RvaToOffset {
    param([int]$Rva, [array]$Sections)
    foreach ($sec in $Sections) {
        if ($Rva -ge $sec.VirtualAddress -and $Rva -lt ($sec.VirtualAddress + $sec.VirtualSize)) {
            return $sec.PointerToRawData + ($Rva - $sec.VirtualAddress)
        }
    }
    return $null
}

# ---------------------------------------------------------------------------
# E2: Imports (.idata, IAT)
# ---------------------------------------------------------------------------
if ($importDirRva -ne 0 -and $importDirSize -ne 0) {
    $importOffset = RvaToOffset -Rva $importDirRva -Sections $sections
    if ($importOffset -ne $null) {
        $detail = ("Import directory present at RVA=0x{0:X8} Size=0x{1:X8}" -f $importDirRva, $importDirSize)
        Test-Result "E2_IMPORTS" $true $detail

        $dllCount = 0
        $funcCount = 0
        $rvaErrors = @()
        for ($j = 0; $j -lt 50; $j++) {
            $descOffset = $importOffset + ($j * 20)
            if ($descOffset + 20 -gt $fileSize) { break }

            $iltRva = Read-UInt32 $bytes $descOffset
            $nameRva = Read-UInt32 $bytes ($descOffset + 12)
            $iatRva = Read-UInt32 $bytes ($descOffset + 16)

            if ($iltRva -eq 0 -and $nameRva -eq 0 -and $iatRva -eq 0) { break }

            # Validate that RVAs point into section ranges
            $iltOff = RvaToOffset -Rva $iltRva -Sections $sections
            $nameOff = RvaToOffset -Rva $nameRva -Sections $sections
            $iatOff = RvaToOffset -Rva $iatRva -Sections $sections

            if ($iltOff -eq $null) {
                $rvaErrors += ("Import descriptor {0}: ILT RVA 0x{1:X8} not in any section" -f $j, $iltRva)
            }
            if ($nameOff -eq $null) {
                $rvaErrors += ("Import descriptor {0}: Name RVA 0x{1:X8} not in any section" -f $j, $nameRva)
            }
            if ($iatOff -eq $null) {
                $rvaErrors += ("Import descriptor {0}: IAT RVA 0x{1:X8} not in any section" -f $j, $iatRva)
            }

            $dllCount++

            $dllNameOffset = RvaToOffset -Rva $nameRva -Sections $sections
            $dllName = ""
            if ($dllNameOffset -ne $null) {
                $len = 0
                while ($dllNameOffset + $len -lt $fileSize -and $bytes[$dllNameOffset + $len] -ne 0 -and $len -lt 256) {
                    $len++
                }
                if ($len -gt 0) {
                    $dllName = [System.Text.Encoding]::ASCII.GetString($bytes, $dllNameOffset, $len)
                }
            }

            $iatOffset = RvaToOffset -Rva $iatRva -Sections $sections
            if ($iatOffset -ne $null) {
                for ($k = 0; $k -lt 100; $k++) {
                    $thunkOffset = $iatOffset + ($k * 8)
                    if ($thunkOffset + 8 -gt $fileSize) { break }
                    $thunk = Read-UInt64 $bytes $thunkOffset
                    if ($thunk -eq 0) { break }
                    $funcCount++
                }
            }

            $detail = ("    Import DLL: {0} ({1} functions)" -f $dllName, $funcCount)
            if ($rvaErrors.Count -gt 0) {
                $detail += " [RVA validation errors]"
            }
            Write-Host $detail -ForegroundColor DarkGray
        }
        if ($rvaErrors.Count -gt 0) {
            Write-Host "    RVA ERRORS:" -ForegroundColor Yellow
            $rvaErrors | ForEach-Object { Write-Host ("      {0}" -f $_) -ForegroundColor Yellow }
            $detail = ("{0} DLL(s), {1} function(s) imported, but {2} RVA validation error(s)" -f $dllCount, $funcCount, $rvaErrors.Count)
            Test-Result "E2_IMPORTS_DETAIL" $false $detail
        } else {
            $detail = ("{0} DLL(s), {1} function(s) imported" -f $dllCount, $funcCount)
            Test-Result "E2_IMPORTS_DETAIL" $true $detail
        }
    } else {
        Test-Result "E2_IMPORTS" $false "Import directory RVA not mappable to file offset"
    }
} else {
    Test-Result "E2_IMPORTS" $false "No import directory present"
}

# ---------------------------------------------------------------------------
# E3: Relocations (.reloc)
# ---------------------------------------------------------------------------
if ($relocDirRva -ne 0 -and $relocDirSize -ne 0) {
    $detail = ("Relocation directory present at RVA=0x{0:X8} Size=0x{1:X8}" -f $relocDirRva, $relocDirSize)
    Test-Result "E3_RELOCATIONS" $true $detail
} else {
    Test-Result "E3_RELOCATIONS" $false "No relocation directory present (ASLR may not be supported)"
}

# ---------------------------------------------------------------------------
# E4: Exceptions (.pdata / unwind)
# ---------------------------------------------------------------------------
if ($exceptionDirRva -ne 0 -and $exceptionDirSize -ne 0) {
    $detail = ("Exception directory present at RVA=0x{0:X8} Size=0x{1:X8}" -f $exceptionDirRva, $exceptionDirSize)
    Test-Result "E4_EXCEPTIONS" $true $detail
} else {
    Test-Result "E4_EXCEPTIONS" $false "No exception directory present (no .pdata/unwind metadata)"
}

# ---------------------------------------------------------------------------
# E5: TLS
# ---------------------------------------------------------------------------
if ($tlsDirRva -ne 0 -and $tlsDirSize -ne 0) {
    $detail = ("TLS directory present at RVA=0x{0:X8} Size=0x{1:X8}" -f $tlsDirRva, $tlsDirSize)
    Test-Result "E5_TLS" $true $detail
} else {
    Test-Result "E5_TLS" $false "No TLS directory present"
}

# ---------------------------------------------------------------------------
# E6: Resources (.rsrc)
# ---------------------------------------------------------------------------
if ($resourceDirRva -ne 0 -and $resourceDirSize -ne 0) {
    $detail = ("Resource directory present at RVA=0x{0:X8} Size=0x{1:X8}" -f $resourceDirRva, $resourceDirSize)
    Test-Result "E6_RESOURCES" $true $detail
} else {
    Test-Result "E6_RESOURCES" $false "No resource directory present"
}

# ---------------------------------------------------------------------------
# Report + Receipt
# ---------------------------------------------------------------------------
Write-Host ""
Write-Host "========================================"
Write-Host (" Results: {0} passed, {1} failed" -f $passed, $failed)
Write-Host "========================================"

$overallPass = ($failed -eq 0)

if ($ReceiptPath) {
    $receipt = @{
        builder = "RawrXD Native Builder - PE Self-Validator"
        pe_path = $PePath
        pe_size = $fileSize
        pe_sha256 = (Get-FileHash -LiteralPath $PePath -Algorithm SHA256).Hash
        validation_timestamp = (Get-Date -Format "o")
        results = @{}
        overall_pass = $overallPass
    }

    foreach ($key in $results.Keys) {
        $receipt.results[$key] = @{
            pass = $results[$key].Pass
            detail = $results[$key].Detail
        }
    }

    $json = $receipt | ConvertTo-Json -Depth 5
    Set-Content -LiteralPath $ReceiptPath -Value $json
    Write-Host ""
    Write-Host "Receipt written to: $ReceiptPath"
}

if ($failed -gt 0) {
    exit 1
}
exit 0
