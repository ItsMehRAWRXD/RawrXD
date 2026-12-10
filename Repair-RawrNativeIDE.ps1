#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$RepoRoot = "F:\rawrxd",
    [string]$ExpectedPanelSha256,
    [string]$ExpectedAsmSha256,
    [string]$RouteContract,
    [switch]$Apply,
    [switch]$RepairB288
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# REL01: Absolute path enforcement
if (-not [System.IO.Path]::IsPathRooted($RepoRoot)) {
    throw "[REL01 FAIL] RepoRoot must be an absolute filesystem path."
}
if (-not (Test-Path -LiteralPath $RepoRoot)) {
    throw "[REL01 FAIL] RepoRoot not found: $RepoRoot"
}
Set-Location -LiteralPath $RepoRoot

function Fail([string]$Id, [string]$Msg) {
    Write-Host "[$Id FAIL] $Msg" -ForegroundColor Red
    exit 1
}
function Info([string]$Id, [string]$Msg) {
    Write-Host "[$Id] $Msg" -ForegroundColor Gray
}
function Ok([string]$Id, [string]$Msg) {
    Write-Host "[$Id PASS] $Msg" -ForegroundColor Green
}

# REL02: Source revision integrity
Write-Host "=== REL01-REL03: Workspace Revision, Hashes & Backup Audit ===" -ForegroundColor Cyan
$branch = (& git -C $RepoRoot rev-parse --abbrev-ref HEAD).Trim()
$commit = (& git -C $RepoRoot rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0) { Fail "REL02" "Git revision query failed at $RepoRoot" }
Info "REL02" "Branch: $branch | Commit: $commit"

$panelPath     = Join-Path $RepoRoot "src\win32app\Win32IDE_CompilerPanel.cpp"
$asmPath       = Join-Path $RepoRoot "src\asm\toolchain\rawr_native_toolchain_unified.asm"
$lifecyclePath = Join-Path $RepoRoot "src\win32app\Win32IDE_lifecycle.cpp"

if (-not (Test-Path -LiteralPath $panelPath)) {
    $found = Get-ChildItem -Path (Join-Path $RepoRoot "src") -Recurse -Filter "Win32IDE_CompilerPanel.cpp" | Select-Object -First 1
    if (-not $found) { Fail "REL01" "Win32IDE_CompilerPanel.cpp not found under $RepoRoot\src" }
    $panelPath = $found.FullName
}
if (-not (Test-Path -LiteralPath $asmPath)) {
    $found = Get-ChildItem -Path (Join-Path $RepoRoot "src") -Recurse -Filter "rawr_native_toolchain_unified.asm" | Select-Object -First 1
    if (-not $found) { Fail "REL01" "rawr_native_toolchain_unified.asm not found under $RepoRoot\src" }
    $asmPath = $found.FullName
}
if (-not (Test-Path -LiteralPath $lifecyclePath)) {
    $found = Get-ChildItem -Path (Join-Path $RepoRoot "src") -Recurse -Filter "Win32IDE_lifecycle.cpp" | Select-Object -First 1
    if (-not $found) { Fail "REL01" "Win32IDE_lifecycle.cpp not found under $RepoRoot\src" }
    $lifecyclePath = $found.FullName
}

$actualPanelSha     = (Get-FileHash -LiteralPath $panelPath -Algorithm SHA256).Hash
$actualAsmSha       = (Get-FileHash -LiteralPath $asmPath -Algorithm SHA256).Hash
$actualLifecycleSha = (Get-FileHash -LiteralPath $lifecyclePath -Algorithm SHA256).Hash

Info "REL02" "Win32IDE_CompilerPanel.cpp         SHA256: $actualPanelSha"
Info "REL02" "rawr_native_toolchain_unified.asm  SHA256: $actualAsmSha"
Info "REL02" "Win32IDE_lifecycle.cpp             SHA256: $actualLifecycleSha"

# REL10 & REL11: Symbol Owner & CMake Reference Inventory (Read-Only)
Write-Host "`n=== REL10-REL11: Symbol Owner & CMake Reference Inventory ===" -ForegroundColor Cyan
foreach ($sym in @("WaitForFenceBounded", "DispatchRgieCognitiveAsync", "RawrNativeAssembleSourceBuffer", "RawrCoff_BuildMinimalObject", "RawrPe_BuildExe64", "B288_AssembleAndBuildPe64")) {
    $hits = Get-ChildItem -Path (Join-Path $RepoRoot "src") -Recurse -Include *.cpp,*.c,*.asm,*.h |
        Select-String -Pattern "\b$sym\b"
    Info "INV" "Symbol [$sym]: $($hits.Count) hit(s)"
    foreach ($h in $hits) {
        Info "INV" "  $($h.Path):$($h.LineNumber) -> $($h.Line.Trim())"
    }
}

$cmakeHits = Get-ChildItem -Path $RepoRoot -Recurse -Filter "CMakeLists.txt" |
    Select-String -Pattern "\b(rawr_native_toolchain|RawrXD-Win32IDE-Native|strata_bridge_acceptance|deep2_strata_chat|hexmag_repeat_tuner_cert)\b"
foreach ($ch in $cmakeHits) {
    Info "CMAKE" "$($ch.Path):$($ch.LineNumber) -> $($ch.Line.Trim())"
}

# List all .asm files in src/asm and src/win32app
Write-Host "`n=== REL02: MASM Source Inventory ===" -ForegroundColor Cyan
Get-ChildItem -Path (Join-Path $RepoRoot "src\asm") -Recurse -Filter "*.asm" | ForEach-Object { Info "ASM" $_.FullName }
Get-ChildItem -Path (Join-Path $RepoRoot "src\win32app") -Recurse -Filter "*.asm" | ForEach-Object { Info "ASM" $_.FullName }

if (-not $Apply) {
    Write-Host "`n[STEP A AUDIT COMPLETE] No files were modified." -ForegroundColor Yellow
    Write-Host "To apply verified repairs, pass -Apply -ExpectedPanelSha256 '$actualPanelSha'" -ForegroundColor Yellow
    exit 0
}

# =============================================================================
# STEP B: SHA-256 Guarded Verification & Byte-Preserving Backup (REL02, REL03)
# =============================================================================
if ([string]::IsNullOrWhiteSpace($ExpectedPanelSha256) -or ($ExpectedPanelSha256 -ne $actualPanelSha)) {
    Fail "REL02" "Panel SHA-256 mismatch. Expected='$ExpectedPanelSha256', Actual='$actualPanelSha'"
}
if ($RepairB288 -and ([string]::IsNullOrWhiteSpace($ExpectedAsmSha256) -or ($ExpectedAsmSha256 -ne $actualAsmSha))) {
    Fail "REL02" "ASM SHA-256 mismatch. Expected='$ExpectedAsmSha256', Actual='$actualAsmSha'"
}

$stamp  = Get-Date -Format "yyyyMMdd_HHmmss"
$bakDir = Join-Path $RepoRoot ".repair_backups\$stamp"
New-Item -ItemType Directory -Path $bakDir -Force | Out-Null
[System.IO.File]::WriteAllBytes((Join-Path $bakDir "Win32IDE_CompilerPanel.cpp"), [System.IO.File]::ReadAllBytes($panelPath))
[System.IO.File]::WriteAllBytes((Join-Path $bakDir "rawr_native_toolchain_unified.asm"), [System.IO.File]::ReadAllBytes($asmPath))
[System.IO.File]::WriteAllBytes((Join-Path $bakDir "Win32IDE_lifecycle.cpp"), [System.IO.File]::ReadAllBytes($lifecyclePath))
Ok "REL03" "Byte-preserving backups written to $bakDir"

# =============================================================================
# REL04, REL05, REL06, REL08: Surgical Repair of Win32IDE_CompilerPanel.cpp
# Preserves asymmetrical 4-arg MASM64 ABI:
#   - RawrNativeAssembleSourceBuffer(const char* src, size_t srcLen, uint8_t* dstCode, size_t dstCap) -> int64_t
#   - RawrCoff_BuildMinimalObject(uint8_t* dstCoff, size_t dstCap, const uint8_t* code, size_t codeLen) -> int64_t
#   - RawrPe_BuildExe64(uint8_t* dstPe, size_t dstCap, const uint8_t* code, size_t codeLen) -> int64_t
# =============================================================================
Write-Host "`n=== REL04-REL08: Applying Surgical Compiler Panel Repairs ===" -ForegroundColor Cyan
$panelSrc = [System.IO.File]::ReadAllText($panelPath)

# Pattern 1: Replace 5-arg extern "C" declarations with exact 4-arg MASM64 ABI
$pat1 = '(?s)extern\s+"C"\s*\{[^}]*RawrNativeAssembleSourceBuffer[^}]*\}'
$m1 = [regex]::Matches($panelSrc, $pat1)
if ($m1.Count -ne 1) { Fail "REL04" "Expected exactly 1 extern `"C`" toolchain block in $panelPath, matched $($m1.Count)" }

$rep1 = @'
extern "C" {
    // Exact asymmetrical Windows x64 MASM64 ABI:
    //   Assembler: RCX = srcText, RDX = srcLen, R8 = dstCodeBuf, R9 = dstCodeCap -> RAX = emitted bytes (>0) or <= 0 on failure
    int64_t __fastcall RawrNativeAssembleSourceBuffer(
        const char* srcText,
        size_t      srcLen,
        uint8_t*    dstCodeBuf,
        size_t      dstCodeCap);

    //   COFF Emitter: RCX = dstCoffBuf, RDX = dstCoffCap, R8 = codeBuf, R9 = codeLen -> RAX = emitted bytes (>0) or <= 0 on failure
    int64_t __fastcall RawrCoff_BuildMinimalObject(
        uint8_t*       dstCoffBuf,
        size_t         dstCoffCap,
        const uint8_t* codeBuf,
        size_t         codeLen);

    //   PE32+ Emitter: RCX = dstPeBuf, RDX = dstPeCap, R8 = codeBuf (raw machine code), R9 = codeLen -> RAX = emitted bytes (>0) or <= 0 on failure
    int64_t __fastcall RawrPe_BuildExe64(
        uint8_t*       dstPeBuf,
        size_t         dstPeCap,
        const uint8_t* codeBuf,
        size_t         codeLen);
}
'@
$panelSrc = [regex]::Replace($panelSrc, $pat1, $rep1, 1)

# Pattern 2: Repair Stage 1 assembler call (Source, SourceLen, CodeDest, Capacity) & RAX byte count check
$pat2 = '(?s)(?:int|int64_t|long)\s+\w+\s*=\s*RawrNativeAssembleSourceBuffer\s*\([^;]+\);\s*if\s*\([^\)]+\)\s*\{[^}]*\}'
$m2 = [regex]::Matches($panelSrc, $pat2)
if ($m2.Count -ne 1) { Fail "REL04" "Expected exactly 1 Stage 1 RawrNativeAssembleSourceBuffer call block in $panelPath, matched $($m2.Count)" }

$rep2 = @'
int64_t codeBytes = RawrNativeAssembleSourceBuffer(
        sourceText.data(),
        sourceText.size(),
        codeBuf.data(),
        codeBuf.size());
    if (codeBytes <= 0 || static_cast<size_t>(codeBytes) > codeBuf.size()) {
        result.success = false;
        result.emittedBytes = 0;
        result.diagnostics = "[NativeCompiler] Stage 1 assembly failed (RAX <= 0); source rejected without modification.";
        return result;
    }
'@
$panelSrc = [regex]::Replace($panelSrc, $pat2, $rep2, 1)

# Pattern 3: Repair Stage 2 COFF call (Dest, Capacity, CodeSource, CodeLen)
$pat3 = '(?s)(?:int|int64_t|long)\s+\w+\s*=\s*RawrCoff_BuildMinimalObject\s*\([^;]+\);\s*if\s*\([^\)]+\)\s*\{[^}]*\}'
$m3 = [regex]::Matches($panelSrc, $pat3)
if ($m3.Count -ne 1) { Fail "REL05" "Expected exactly 1 Stage 2 RawrCoff_BuildMinimalObject call block in $panelPath, matched $($m3.Count)" }

$rep3 = @'
int64_t coffBytes = RawrCoff_BuildMinimalObject(
        coffBuf.data(),
        coffBuf.size(),
        codeBuf.data(),
        static_cast<size_t>(codeBytes));
    if (coffBytes <= 0 || static_cast<size_t>(coffBytes) > coffBuf.size()) {
        result.success = false;
        result.emittedBytes = 0;
        result.diagnostics = "[NativeCompiler] Stage 2 COFF emission failed (RAX <= 0).";
        return result;
    }
'@
$panelSrc = [regex]::Replace($panelSrc, $pat3, $rep3, 1)

# Pattern 4: Repair Stage 3 PE32+ call (Dest=peBuf, Capacity=peBuf.size(), CodeSource=codeBuf, CodeLen=codeBytes)
$pat4 = '(?s)(?:int|int64_t|long)\s+\w+\s*=\s*RawrPe_BuildExe64\s*\([^;]+\);\s*if\s*\([^\)]+\)\s*\{[^}]*\}'
$m4 = [regex]::Matches($panelSrc, $pat4)
if ($m4.Count -ne 1) { Fail "REL06" "Expected exactly 1 Stage 3 RawrPe_BuildExe64 call block in $panelPath, matched $($m4.Count)" }

$rep4 = @'
int64_t peBytes = RawrPe_BuildExe64(
        peBuf.data(),
        peBuf.size(),
        codeBuf.data(),
        static_cast<size_t>(codeBytes));
    if (peBytes <= 0 || static_cast<size_t>(peBytes) > peBuf.size()) {
        result.success = false;
        result.emittedBytes = 0;
        result.diagnostics = "[NativeCompiler] Stage 3 PE32+ emission failed (RAX <= 0).";
        return result;
    }
'@
$panelSrc = [regex]::Replace($panelSrc, $pat4, $rep4, 1)
[System.IO.File]::WriteAllText($panelPath, $panelSrc, [System.Text.UTF8Encoding]::new($false))
Ok "REL04-REL06" "Patched Win32IDE_CompilerPanel.cpp with exact 4-arg MASM64 ABI and isolated codeBuf -> PE32+ Stage 3"

# =============================================================================
# REL07: Optional Surgical Repair of B288_AssembleAndBuildPe64 ONLY (Preserves rest of ASM)
# ABI: RCX = Source, RDX = SourceLen, R8 = PEDestination, R9 = PECapacity
# Uses Win32 GetProcessHeap / HeapAlloc / HeapFree (no unprobed stack allocation)
# =============================================================================
if ($RepairB288) {
    Write-Host "`n=== REL07: Surgical Repair of B288_AssembleAndBuildPe64 in rawr_native_toolchain_unified.asm ===" -ForegroundColor Cyan
    $asmSrc = [System.IO.File]::ReadAllText($asmPath)
    # Ensure EXTERN declarations exist for GetProcessHeap, HeapAlloc, HeapFree
    foreach ($winApi in @("GetProcessHeap", "HeapAlloc", "HeapFree")) {
        if ($asmSrc -notmatch "\b$winApi\b") {
            $asmSrc = "EXTERN $winApi : PROC`r`n" + $asmSrc
        }
    }
    $b288Pat = '(?s)B288_AssembleAndBuildPe64\s+PROC\b.*?B288_AssembleAndBuildPe64\s+ENDP'
    $b288Matches = [regex]::Matches($asmSrc, $b288Pat)
    if ($b288Matches.Count -ne 1) {
        Fail "REL07" "Expected exactly 1 B288_AssembleAndBuildPe64 PROC..ENDP in $asmPath, matched $($b288Matches.Count)"
    }
    $b288Rep = @'
B288_AssembleAndBuildPe64 PROC FRAME
push rbx
.pushreg rbx
push rsi
.pushreg rsi
push rdi
.pushreg rdi
push r12
.pushreg r12
push r13
.pushreg r13
push r14
.pushreg r14
push r15
.pushreg r15
sub rsp, 40                 ; 32-byte shadow space + 8-byte alignment
.allocstack 40
.endprolog
; Preserve incoming source-first arguments:
; RCX = srcPtr, RDX = srcLen, R8 = dstPePtr, R9 = dstPeCap
mov r12, rcx                ; srcPtr
mov r13, rdx                ; srcLen
mov r14, r8                 ; dstPePtr
mov r15, r9                 ; dstPeCap
xor rbx, rbx                ; hHeap = NULL
xor rsi, rsi                ; pCodeBuf = NULL
mov rdi, -1                 ; default failure return (-1)
test r12, r12
jz @@b288_cleanup
test r13, r13
jz @@b288_cleanup
test r14, r14
jz @@b288_cleanup
test r15, r15
jz @@b288_cleanup
; Allocate independent 1 MiB heap buffer for Stage 1 raw machine code
call GetProcessHeap
test rax, rax
jz @@b288_cleanup
mov rbx, rax
mov rcx, rbx                ; hHeap
mov edx, 00000008h          ; HEAP_ZERO_MEMORY
mov r8,  1048576            ; 1 MiB capacity
call HeapAlloc
test rax, rax
jz @@b288_cleanup
mov rsi, rax                ; pCodeBuf
; Stage 1: RawrNativeAssembleSourceBuffer(RCX=srcPtr, RDX=srcLen, R8=pCodeBuf, R9=1MiB)
mov rcx, r12
mov rdx, r13
mov r8,  rsi
mov r9,  1048576
call RawrNativeAssembleSourceBuffer
test rax, rax
jle @@b288_cleanup
cmp rax, 1048576
ja @@b288_cleanup
; Stage 3: RawrPe_BuildExe64(RCX=dstPePtr, RDX=dstPeCap, R8=pCodeBuf, R9=codeBytes)
mov rcx, r14
mov rdx, r15
mov r8,  rsi
mov r9,  rax
call RawrPe_BuildExe64
mov rdi, rax                ; capture emitted PE32+ byte count (or <= 0 on failure)
@@b288_cleanup:
test rsi, rsi
jz @@b288_ret
mov rcx, rbx                ; hHeap
xor edx, edx                ; dwFlags = 0
mov r8,  rsi                ; lpMem = pCodeBuf
call HeapFree
@@b288_ret:
mov rax, rdi
add rsp, 40
pop r15
pop r14
pop r13
pop r12
pop rdi
pop rsi
pop rbx
ret
B288_AssembleAndBuildPe64 ENDP
'@
    $asmSrc = [regex]::Replace($asmSrc, $b288Pat, $b288Rep, 1)
    [System.IO.File]::WriteAllText($asmPath, $asmSrc, [System.Text.UTF8Encoding]::new($false))
    Ok "REL07" "Surgically repaired B288_AssembleAndBuildPe64 with Win32 HeapAlloc/HeapFree and source-first ABI"
}

# =============================================================================
# REL09: Explicit JSON Route Contract Patching for Win32IDE_lifecycle.cpp
# =============================================================================
if (-not [string]::IsNullOrWhiteSpace($RouteContract)) {
    Write-Host "`n=== REL09: Applying Explicit Route Contract to Win32IDE_lifecycle.cpp ===" -ForegroundColor Cyan
    if (-not (Test-Path -LiteralPath $RouteContract)) {
        Fail "REL09" "RouteContract JSON file not found: $RouteContract"
    }
    $contract = Get-Content -LiteralPath $RouteContract -Raw | ConvertFrom-Json
    if ($contract.lifecycleSha256 -ne $actualLifecycleSha) {
        Fail "REL09" "Lifecycle SHA-256 mismatch. Expected='$($contract.lifecycleSha256)', Actual='$actualLifecycleSha'"
    }
    $lcSrc = [System.IO.File]::ReadAllText($lifecyclePath)
    $occurrences = ([regex]::Matches($lcSrc, [regex]::Escape($contract.exactOld))).Count
    if ($occurrences -ne 1) {
        Fail "REL09" "exactOld must match strictly once in $lifecyclePath; matched $occurrences times."
    }
    $lcSrc = $lcSrc.Replace($contract.exactOld, $contract.exactNew)
    [System.IO.File]::WriteAllText($lifecyclePath, $lcSrc, [System.Text.UTF8Encoding]::new($false))
    Ok "REL09" "Applied verified exact routing block to $lifecyclePath"
} else {
    Info "REL09" "No -RouteContract JSON supplied; Win32IDE_lifecycle.cpp left untouched."
}
Write-Host "`n[STEP B COMPLETE] Source-level repairs applied cleanly. Run independent target builds and certification gates next." -ForegroundColor Green