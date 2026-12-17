$content = Get-Content 'F:\rawrxd\genesis_semantics.asm' -Raw
$newProc = Get-Content 'F:\rawrxd\genesis_selftest_new.asm' -Raw
$start = $content.IndexOf('gl_selftest PROC')
$end = $content.IndexOf('gl_selftest ENDP') + ('gl_selftest ENDP').Length
$newContent = $content.Substring(0, $start) + $newProc + $content.Substring($end)
$utf8NoBOM = New-Object System.Text.UTF8Encoding $false
[System.IO.File]::WriteAllLines('F:\rawrxd\genesis_semantics.asm', $newContent.Split("`n"), $utf8NoBOM)
Write-Host 'gl_selftest replaced successfully'
Write-Host ('New file length: ' + $newContent.Length)
