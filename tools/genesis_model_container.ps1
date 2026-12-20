param([Parameter(Mandatory=$true)][string]$InputPath,[string]$OutputPath,[switch]$Unpack)
$ErrorActionPreference='Stop'
if(!$OutputPath){$OutputPath=if($Unpack){$InputPath -replace '\.gmb$','.restored'}else{$InputPath+'.gmb'}}
if(!$Unpack){
  $bytes=[IO.File]::ReadAllBytes($InputPath);$sha=(Get-FileHash $InputPath -Algorithm SHA256).Hash
  $ms=[IO.MemoryStream]::new();$magic=[Text.Encoding]::ASCII.GetBytes('GMB1');$ms.Write($magic,0,$magic.Length)
  $bw=[IO.BinaryWriter]::new($ms);$bw.Write([UInt64]$bytes.Length);$bw.Write([Text.Encoding]::ASCII.GetBytes($sha))
  $ds=[IO.Compression.DeflateStream]::new($ms,[IO.Compression.CompressionMode]::Compress,$true);$ds.Write($bytes,0,$bytes.Length);$ds.Dispose();[IO.File]::WriteAllBytes($OutputPath,$ms.ToArray())
  Write-Output 'MODE=NUUN_LOSSLESS';Write-Output ('SOURCE_BYTES='+$bytes.Length);Write-Output ('PACKED_BYTES='+((Get-Item $OutputPath).Length));Write-Output ('SOURCE_SHA256='+$sha);Write-Output ('PACKED='+$OutputPath)
}else{
  $all=[IO.File]::ReadAllBytes($InputPath);if([Text.Encoding]::ASCII.GetString($all,0,4)-ne 'GMB1'){throw 'INVALID_GMB'}
  $size=[BitConverter]::ToUInt64($all,4);$expected=[Text.Encoding]::ASCII.GetString($all,12,64);$ms=[IO.MemoryStream]::new($all,76,$all.Length-76)
  $ds=[IO.Compression.DeflateStream]::new($ms,[IO.Compression.CompressionMode]::Decompress);$out=[IO.MemoryStream]::new();$ds.CopyTo($out);$bytes=$out.ToArray()
  if($bytes.Length -ne $size){throw 'SIZE_MISMATCH'};[IO.File]::WriteAllBytes($OutputPath,$bytes);$actual=(Get-FileHash $OutputPath -Algorithm SHA256).Hash
  Write-Output 'MODE=UN_RECONSTRUCT'
  Write-Output ('RESTORED_BYTES='+$bytes.Length)
  Write-Output ('RESTORED_SHA256='+$actual)
  Write-Output ('BYTE_EXACT_MATCH='+($actual -eq $expected))
  Write-Output ('RESTORED='+$OutputPath)
}
