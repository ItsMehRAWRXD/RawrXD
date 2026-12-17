$reapscPath = "F:\rawrxd\gemma3-1b-Q2_K.gguf"
$fs = [System.IO.File]::OpenRead($reapscPath)
$br = New-Object System.IO.BinaryReader($fs)
$magic = [System.Text.Encoding]::ASCII.GetString($br.ReadBytes(4))
$version = $br.ReadUInt32()
$tensorCount = $br.ReadUInt64()
$kvCount = $br.ReadUInt64()
Write-Output "Magic: $magic"
Write-Output "Version: $version"
Write-Output "Tensor count: $tensorCount"
Write-Output "KV count: $kvCount"
Write-Output "Header offset: $($fs.Position)"
for($i=0;$i -lt 5;$i++){
    $keyLen = $br.ReadUInt64()
    $key = [System.Text.Encoding]::UTF8.GetString($br.ReadBytes([int]$keyLen))
    $valType = $br.ReadUInt32()
    switch($valType){
        0 { $val = $br.ReadUInt32() }
        1 { $val = $br.ReadInt32() }
        2 { $val = $br.ReadUInt64() }
        3 { $val = $br.ReadInt64() }
        4 { $val = $br.ReadSingle() }
        5 { $val = $br.ReadDouble() }
        8 { $len = $br.ReadUInt64(); $val = [System.Text.Encoding]::UTF8.GetString($br.ReadBytes([int]$len)) }
        default { $val = "<type $valType>" }
    }
    Write-Output "KV: $key = $val (type $valType)"
}
$fs.Close()
