$ErrorActionPreference = "Stop"
Set-Location F:\rawrxd

Write-Host "=== 1. Pure-PowerShell Patching B288 ASM & Win32IDE_lifecycle.cpp ===" -ForegroundColor Cyan

# Patch A: rawr_native_toolchain_unified.asm
$asmPath = "F:\rawrxd\src\asm\toolchain\rawr_native_toolchain_unified.asm"
$asm = [IO.File]::ReadAllText($asmPath)
if ($asm -notmatch '@b288_ret:') {
    $b288Body = @"
    ; Step 2: Build COFF .obj from machine code (heap scratch)
    lea     rcx, [rsi + 65536]        ; RCX = COFF output buffer (heap)
    mov     rdx, 65536                ; RDX = COFF capacity
    mov     r8,  rsi                  ; R8 = code bytes ptr (heap)
    mov     r9,  r12                  ; R9 = code size (codeBytes in r12)
    call    RawrCoff_BuildMinimalObject
    test    rax, rax
    jz      @b288_fail                ; RAX = 0 means failure

    ; Step 3: Emit PE32+ executable from raw machine code (heap codeBuf)
    mov     rcx, r14                  ; RCX = dstPeBuffer (preserved)
    mov     rdx, r15                  ; RDX = dstPeCapacity (preserved)
    mov     r8,  rsi                  ; R8 = raw machine code (NOT coffBuf)
    mov     r9,  r12                  ; R9 = codeBytes
    call    RawrPe_BuildExe64
    test    rax, rax
    jz      @b288_fail                ; RAX = 0 means failure
    mov     rdi, rax                  ; RDI = PE byte count
    jmp     @b288_done

@b288_fail:
    xor     eax, eax
    jmp     @b288_done

@b288_done:
    test    rsi, rsi
    jz      @b288_ret
    call    GetProcessHeap
    test    rax, rax
    jz      @b288_ret
    mov     rcx, rax                  ; hHeap
    xor     edx, edx                  ; dwFlags = 0
    mov     r8,  rsi                  ; lpMem
    call    HeapFree

@b288_ret:
    mov     rax, rdi                  ; Return PE byte count (0 on failure)
    add     rsp, 40
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
B288_AssembleAndBuildPe64 ENDP
"@
    $rx = [regex]::new('(?is)(;\s*Step 2:.*?|lea\s+rcx,\s*\[rsp\s*\+\s*65536\].*?)B288_AssembleAndBuildPe64\s+ENDP')
    if (-not $rx.IsMatch($asm)) { throw "B288 Stage 2/3 block not matched in $asmPath" }
    $asm = $rx.Replace($asm, $b288Body, 1)
    [IO.File]::WriteAllText($asmPath, $asm)
    Write-Host "[PATCHED] rawr_native_toolchain_unified.asm" -ForegroundColor Green
} else {
    Write-Host "[SKIP] rawr_native_toolchain_unified.asm already patched" -ForegroundColor Yellow
}

# Patch B: Win32IDE_lifecycle.cpp
$lcPath = "F:\rawrxd\src\win32app\Win32IDE_lifecycle.cpp"
$lc = [IO.File]::ReadAllText($lcPath)
$anchor = "const int command = static_cast<int>(LOWORD(wParam));"
if ($lc -notmatch 'Win32IDE_OnNativeBuildCommand') {
    if ($lc.IndexOf($anchor) -lt 0) { throw "Anchor not found in $lcPath" }
    $hook = $anchor + "`r`n                if (command == 40101 || command == 40102) {`r`n                    extern `"C`" void Win32IDE_OnNativeBuildCommand(HWND hEditor, HWND hCompilerLogEdit);`r`n                    if (ide) { Win32IDE_OnNativeBuildCommand(ide->getEditor(), ide->getTerminalOutputPane()); }`r`n                    return 0;`r`n                }"
    $lc = $lc.Replace($anchor, $hook)
    [IO.File]::WriteAllText($lcPath, $lc)
    Write-Host "[PATCHED] Win32IDE_lifecycle.cpp" -ForegroundColor Green
} else {
    Write-Host "[SKIP] Win32IDE_lifecycle.cpp already patched" -ForegroundColor Yellow
}

Write-Host "=== 2. Building RawrXD-Win32IDE-Native ===" -ForegroundColor Cyan
Get-Process msbuild, cl, link, ml64 -ErrorAction SilentlyContinue | Stop-Process -Force
cmake -S F:\rawrxd -B F:\rawrxd\build -DFETCHCONTENT_SOURCE_DIR_ZLIB="F:\rawrxd\build\_deps\zlib-src" -DFETCHCONTENT_FULLY_DISCONNECTED=ON
if ($LASTEXITCODE -ne 0) { throw "CMake configure failed" }
cmake --build F:\rawrxd\build --config Release --target RawrXD-Win32IDE-Native -- /m:8
if ($LASTEXITCODE -ne 0) { throw "Build failed" }

Write-Host "=== 3. Running NIC0 & Core Non-GPU CTest ===" -ForegroundColor Cyan
ctest --test-dir F:\rawrxd\build -C Release -R "NIC0" --output-on-failure
if ($LASTEXITCODE -ne 0) { throw "NIC0 tests failed" }
$exclude = '(r9700|rx7800|vulkan_dual_gpu_entropy_parity|entropy_parity_dual_concurrent)'
ctest --test-dir F:\rawrxd\build -C Release -E $exclude --output-on-failure --output-log F:\rawrxd\build\core_certification.log --timeout 180 -j 1
if ($LASTEXITCODE -ne 0) { throw "Core CTest failed" }

Write-Host "=== 4. GUI Startup & SHA-256 Receipt ===" -ForegroundColor Cyan
if (Test-Path ".\verify_real_gui_startup.ps1") {
    .\verify_real_gui_startup.ps1 -Mode ide
    if ($LASTEXITCODE -ne 0) { throw "GUI startup failed" }
}
$rev = (git rev-parse HEAD).Trim()
$exe = "F:\rawrxd\build\bin\Release\RawrXD-Win32IDE-Native.exe"
$hash = (Get-FileHash $exe -Algorithm SHA256).Hash
"$rev  $hash  build/bin/Release/RawrXD-Win32IDE-Native.exe" | Tee-Object -FilePath "F:\rawrxd\IDE_CERTIFICATION_RECEIPT.txt"