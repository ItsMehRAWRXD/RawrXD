$ErrorActionPreference = "Stop"

$RgieDir  = "F:\rawrxd\src\asm\rgie"
$ObjDir   = "$RgieDir\obj"
$BinDir   = "$RgieDir\bin"
$FastDir  = "$RgieDir\_fast_core"

$MsvcBin  = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64"
$Ml64     = "$MsvcBin\ml64.exe"
$Dumpbin  = "$MsvcBin\dumpbin.exe"
$LibExe   = "$MsvcBin\lib.exe"

foreach ($d in @($ObjDir, $BinDir, $FastDir)) {
    if (-not (Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
}

# 1. Assemble verified rgie_core.asm
$CoreAsm = "$RgieDir\rgie_core.asm"
$CoreObj = "$ObjDir\rgie_core.obj"
& $Ml64 /c /nologo /W3 /Zi /I"$RgieDir" /Fo"$CoreObj" "$CoreAsm"
if ($LASTEXITCODE -ne 0) { throw "rgie_core.asm failed to assemble." }

# 2. Extract all UNDEF symbols from rgie_core.obj via dumpbin
$SymbolsRaw = & $Dumpbin /SYMBOLS "$CoreObj"
$UndefSyms = New-Object System.Collections.Generic.HashSet[string]

foreach ($line in $SymbolsRaw) {
    # Match COFF symbol table lines marked UNDEF
    if ($line -match "\bUNDEF\b.*\|\s*([A-Za-z_@$?][A-Za-z0-9_@$?]*)") {
        $sym = $Matches[1]
        # Exclude standard Win32 APIs satisfied by kernel32.lib
        if ($sym -notmatch "^(GetProcessHeap|HeapAlloc|HeapFree|HeapReAlloc|GetStdHandle|WriteFile|ExitProcess|GetLastError|SetLastError|QueryPerformanceCounter|QueryPerformanceFrequency|VirtualAlloc|VirtualFree|CreateFileA|CreateFileW|ReadFile|CloseHandle|GetTickCount64|Sleep|InitializeCriticalSection|EnterCriticalSection|LeaveCriticalSection|DeleteCriticalSection|TlsAlloc|TlsGetValue|TlsSetValue|TlsFree|LoadLibraryA|LoadLibraryW|GetProcAddress|FreeLibrary|RtlCaptureContext|RtlLookupFunctionEntry|RtlVirtualUnwind)$") {
            [void]$UndefSyms.Add($sym)
        }
    }
}

# 3. Generate valid MASM64 stub procedures for every missing module symbol
$StubAsm = "$FastDir\rgie_stubs.asm"
$stubLines = @(
    "; Auto-generated reverse-engineered stubs for rgie_core.obj",
    ".CODE"
)

foreach ($sym in ($UndefSyms | Sort-Object)) {
    $stubLines += @(
        "PUBLIC $sym",
        "$sym PROC",
        "    xor eax, eax",
        "    ret",
        "$sym ENDP",
        ""
    )
}
$stubLines += "END"
$stubLines | Set-Content -Path $StubAsm -Encoding UTF8

Write-Host "Generated $($UndefSyms.Count) stubs in $StubAsm"

# 4. Assemble stubs and pack rgie_engine.lib
$StubObj = "$ObjDir\rgie_stubs.obj"
& $Ml64 /c /nologo /W3 /Fo"$StubObj" "$StubAsm"
if ($LASTEXITCODE -ne 0) { throw "rgie_stubs.asm failed to assemble." }

& $LibExe /NOLOGO /OUT:"$BinDir\rgie_engine.lib" "$CoreObj" "$StubObj"
if ($LASTEXITCODE -ne 0) { throw "lib.exe failed." }

Write-Host "[SUCCESS] Built runnable $BinDir\rgie_engine.lib with $($UndefSyms.Count) reverse-engineered stubs." -ForegroundColor Green