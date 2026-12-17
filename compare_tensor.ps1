$reapscPath = "E:\reap_build\cd01_gemma3\gemma3.reapsc"
$ggufPath = "F:\rawrxd\gemma3-1b-Q2_K.gguf"
$reapsc = [System.IO.File]::OpenRead($reapscPath)
$gguf = [System.IO.File]::OpenRead($ggufPath)
$brs = New-Object System.IO.BinaryReader($reapsc)
$brg = New-Object System.IO.BinaryReader($gguf)
$brs.BaseStream.Position = 336654176
$brg.BaseStream.Position = 336654176
$rs = $brs.ReadBytes(64)
$rg = $brg.ReadBytes(64)
$match = $true
for($i=0; $i -lt 64; $i++) {
    if($rs[$i] -ne $rg[$i]) { $match = $false; break }
}
if($match) { Write-Output "MATCH: blk.0.attn_k.weight first 64 bytes match at same offset" }
else { 
    Write-Output "MISMATCH: blk.0.attn_k.weight first 64 bytes differ at same offset"
    for($i=0; $i -lt 16; $i++) { Write-Output "  reapsc[$i]=$($rs[$i]) gguf[$i]=$($rg[$i])" }
}
$reapsc.Close()
$gguf.Close()
