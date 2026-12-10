$files = @(
    'src/backend/colibri_client.cpp',
    'src/ui/MarkdownRtf.cpp',
    'src/debug/DapService.cpp',
    'src/win32app/Win32IDE_SyntaxHighlight.cpp'
)

foreach ($f in $files) {
    if (Test-Path "F:\rawrxd\$f") {
        Write-Host "EXISTS: $f"
    } else {
        Write-Host "MISSING: $f" -ForegroundColor Red
    }
}