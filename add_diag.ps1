$content = Get-Content 'F:\rawrxd\genesis_semantics.asm' -Raw
$old = 'gl_init PROC' + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + '    test rcx, rcx' + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + '    jz gli_bad' + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + '    cmp edx, GL_BYTES' + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + '    jne gli_bad'

$new = 'gl_init PROC' + [char]10 + [char]10 + '    mov QWORD PTR [gl_dbg_init_rcx], rcx' + [char]10 + '    mov DWORD PTR [gl_dbg_init_edx], edx' + [char]10 + '    mov DWORD PTR [gl_dbg_init_reason], 0' + [char]10 + [char]10 + '    test rcx, rcx' + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + '    jz gl_init_fail_null' + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + '    cmp edx, GL_BYTES' + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + [char]10 + '    jne gl_init_fail_size'

if ($content.Contains($old)) {
    $content = $content.Replace($old, $new)
    Set-Content -Path 'F:\rawrxd\genesis_semantics.asm' -Value $content
    Write-Host 'gl_init diagnostics added successfully'
} else {
    Write-Host 'Old string not found'
    $idx = $content.IndexOf('gl_init PROC')
    if ($idx -ge 0) {
        $context = $content.Substring($idx, 200)
        Write-Host "Context around gl_init PROC:"
        Write-Host $context
    }
}
