param([string]$Path = "F:\rawrxd\src\modules\vsix_loader_win32.cpp")
# Rewrites the streaming-style logger calls in the recovered VSIX loader to
# the printf-style variadic form that the production Logger provides.
#
# The recovered file was written against a generation of Logger that took a
# stream expression, but a string literal cannot be the left operand of <<,
# so these call sites do not compile as written.

$ErrorActionPreference = 'Stop'
$text = Get-Content -LiteralPath $Path -Raw

$replacements = @(
    @{
        old = @'
        s_logger.error( "[VSIXLoader] Cannot extract .vsix files in this build. "
                  << "Extract manually to plugins/ directory." << std::endl;
'@
        new = @'
        s_logger.error("[VSIXLoader] Cannot extract .vsix files in this build. "
                       "Extract manually to plugins/ directory.");
'@
    },
    @{
        old = @'
    s_logger.error( "[VSIXLoader] LoadMemoryModule: empty path" << std::endl);
'@
        new = @'
    s_logger.error("[VSIXLoader] LoadMemoryModule: empty path");
'@
    },
    @{
        old = @'
    s_logger.error( "[VSIXLoader] Module not found: " << module_path << std::endl);
'@
        new = @'
    s_logger.error("[VSIXLoader] Module not found: %s", module_path.c_str());
'@
    },
    @{
        old = @'
    s_logger.error( "[VSIXLoader] LoadLibrary failed for " << module_path
                      << " (error " << err << ")" << std::endl;
'@
        new = @'
    s_logger.error("[VSIXLoader] LoadLibrary failed for %s (error %lu)",
                   module_path.c_str(), static_cast<unsigned long>(err));
'@
    },
    @{
        old = @'
              s_logger.error( "[VSIXLoader] Module init failed (code " << result << "): " << moduleName << std::endl;
'@
        new = @'
              s_logger.error("[VSIXLoader] Module init failed (code %d): %s",
                             result, moduleName.c_str());
'@
    },
    @{
        old = @'
    s_logger.info("[VSIXLoader] Loaded memory module: ");
'@
        new = @'
    s_logger.info("[VSIXLoader] Loaded memory module");
'@
    }
)

$applied = 0
foreach ($r in $replacements) {
    if ($text.Contains($r.old)) {
        $text = $text.Replace($r.old, $r.new)
        $applied++
    }
}

Set-Content -LiteralPath $Path -Value $text -NoNewline
Write-Host "applied $applied of $($replacements.Count) logger call site fixes"

# Report anything still using the streaming form.
$remaining = Select-String -LiteralPath $Path -Pattern 's_logger\.\w+\(\s*\[?"' -Context 0,2 |
    Where-Object { ($_.Context.PostContext -join "`n") -match '<<' }
if ($remaining) {
    Write-Host "remaining streaming call sites:"
    foreach ($r in $remaining) { Write-Host ("  L{0}" -f $r.LineNumber) }
} else {
    Write-Host "no streaming call sites remain"
}
