$content = Get-Content -Raw -Path "F:\rawrxd\CMakeLists.txt"

$start = $content.IndexOf("set(RAWRXD_NATIVE_IDE_SOURCES")
$gitIdx = $content.IndexOf("src/win32app/Win32IDE_Git.h", $start)

Write-Host "gitIdx=$gitIdx"
if ($gitIdx -ge 0) {
    $idx = $content.IndexOf("    )", $gitIdx)
    Write-Host "next paren=$idx"
    if ($idx -ge 0) {
        $context = $content.Substring($idx, 20).Replace("`n", '\n')
        Write-Host "context=$context"
    }
}