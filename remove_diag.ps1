$content = Get-Content 'F:\rawrxd\genesis_semantics.asm'
$newContent = $content | Where-Object { $_ -notmatch '^\s*call gl_diag_write' }
$utf8NoBOM = New-Object System.Text.UTF8Encoding $false
[System.IO.File]::WriteAllLines('F:\rawrxd\genesis_semantics.asm', $newContent, $utf8NoBOM)
Write-Host 'Removed gl_diag_write calls from genesis_semantics.asm'
Write-Host ('Remaining: ' + (Select-String 'call gl_diag_write' 'F:\rawrxd\genesis_semantics.asm').Count)
