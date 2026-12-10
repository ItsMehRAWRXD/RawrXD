# 1. Create archive directory for AI-generated status reports
New-Item -ItemType Directory -Force -Path "docs/reports" | Out-Null

# 2. Move stray status/audit markdown files out of root (keeps README, CONTRIBUTING, LICENSE)
$preserve = @("README.md", "CONTRIBUTING.md", "LICENSE.md", "AGENTS.md")
Get-ChildItem -Path . -Filter "*.md" -File | Where-Object { $_.Name -notin $preserve } | ForEach-Object {
    git mv $_.Name "docs/reports/$($_.Name)"
}

# 3. Remove obsolete CMake backup files
$deadCmake = @("CMakeLists.txt.backup", "CMakeLists.txt.old")
foreach ($file in $deadCmake) {
    if (Test-Path $file) { git rm -f $file }
}

# 4. Untrack checked-in WebView2 user data & temp test folders (keeps files on local disk)
$bloatDirs = @(
    "RawrXD.exe.WebView2",
    "RawrXD_v3.0.11.0.exe.WebView2",
    "RawrXD_v3.0.9.0.exe.WebView2",
    "Testing/Temporary"
)
foreach ($dir in $bloatDirs) {
    if (Test-Path $dir) { git rm -r --cached --ignore-unmatch $dir }
}

# 5. Append ignore rules if missing
$ignoreRules = @"

# Runtime WebView2 & Temporary Test Artifacts
*.WebView2/
EBWebView/
Testing/Temporary/
*.backup
*.old
"@
Add-Content -Path ".gitignore" -Value $ignoreRules

Write-Host "Reap complete. Review changes with 'git status' before committing." -ForegroundColor Green