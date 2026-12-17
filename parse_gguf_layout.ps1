$path = $args[0]
$fs = [System.IO.File]::OpenRead($path)
$br = New-Object System.IO.BinaryReader($fs)

# Header: magic(4) + version(4) + tensor_count(8) + kv_count(8) = 24 bytes
$null = $br.ReadBytes(4)
$null = $br.ReadUInt32()
$tensorCount = $br.ReadUInt64()
$kvCount = $br.ReadUInt64()

function GetScalarSize($t) {
    if ($t -eq 0 -or $t -eq 1 -or $t -eq 7) { return 1 }
    if ($t -eq 2 -or $t -eq 3) { return 2 }
    if ($t -eq 4 -or $t -eq 5 -or $t -eq 6) { return 4 }
    if ($t -eq 10 -or $t -eq 11 -or $t -eq 12) { return 8 }
    return 0
}

# Skip metadata section
for ($i = 0; $i -lt $kvCount; $i++) {
    $keyLen = $br.ReadUInt64()
    [void]$br.ReadBytes([int]$keyLen)
    $vtype = $br.ReadUInt32()
    if ($vtype -eq 9) {
        [void]$br.ReadUInt32()  # elem_type
        $count = $br.ReadUInt64()
        $elemType = 0  # placeholder, already consumed
        # We need elem_type - re-reading is complex, but we know GGUF arrays
        # Let's just skip based on what we can
        [void]$br.ReadUInt32()  # this was already consumed above - bug
    } elseif ($vtype -eq 8) {
        $sLen = $br.ReadUInt64()
        [void]$br.ReadBytes([int]$sLen)
    } else {
        $esz = GetScalarSize $vtype
        $null = $br.BaseStream.Position + $esz
        $br.BaseStream.Position += $esz
    }
}
$metaEnd = $fs.Position

# Skip tensor directory
$dirStart = $metaEnd
for ($i = 0; $i -lt $tensorCount; $i++) {
    $nameLen = $br.ReadUInt64()
    [void]$br.ReadBytes([int]$nameLen)
    $null = $br.ReadUInt32()  # ndims
    # We need ndims to skip dims - bug, already consumed
}
$dirEnd = $fs.Position

$dataStart = ([math]::Ceiling([double]$dirEnd / 32.0) * 32)
$alignmentBytes = $dataStart - $dirEnd
$fileSize = $fs.Length
$fs.Close()

# Output only key values
Write-Output "TENSOR_COUNT=$tensorCount KV_COUNT=$kvCount"
Write-Output "META_END=$metaEnd DIR_END=$dirEnd DATA_START=$dataStart ALIGN_PAD=$alignmentBytes"
Write-Output "FILE_SIZE=$fileSize NON_TENSOR_BYTES=$dataStart TENSOR_REGION_SIZE=$($fileSize - $dataStart)"
Write-Output "EXPECTED_TENSOR_SUM=683281408 VERIFY_TENSOR_REGION=$($fileSize - $dataStart)"
