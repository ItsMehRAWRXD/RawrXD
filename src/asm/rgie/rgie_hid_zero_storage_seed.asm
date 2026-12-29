; ==============================================================================
; File: src/asm/rgie/rgie_hid_zero_storage_seed.asm
; Zero-CRT x64 MASM64 Drop-In: Zero-Storage HID/QPC/RDTSC Entropy & Abort Poller
; Dependencies: kernel32.lib only (dynamically resolves user32.dll)
; ==============================================================================

OPTION CASEMAP:NONE

EXTERN LoadLibraryA                 : PROC
EXTERN GetProcAddress               : PROC
EXTERN FreeLibrary                  : PROC
EXTERN QueryPerformanceCounter      : PROC

PUBLIC RGIEHidSeedInit
PUBLIC RGIEHidHarvestEntropy64
PUBLIC RGIEHidPollInteractiveControl
PUBLIC RGIEHidSeedScrubAndShutdown

; ==============================================================================
; Virtual-Key Codes & Control Flags
; ==============================================================================
VK_ESCAPE                       EQU 1Bh
VK_SHIFT                        EQU 10h
VK_CONTROL                      EQU 11h
VK_LBUTTON                      EQU 01h

CTRL_FLAG_ABORT_REQUESTED       EQU 00000001h
CTRL_FLAG_INTERACTIVE_BOOST     EQU 00000002h
CTRL_FLAG_POINTER_MOVED         EQU 00000004h

; ==============================================================================
; Data & Constants
; ==============================================================================
.DATA
ALIGN 16
g_RollingEntropyPool    DQ 9E3779B97F4A7C15h    ; Volatile RAM-only state (never persisted)
g_LastCursorX           DD 0
g_LastCursorY           DD 0
g_HasBaselineCursor     DD 0
g_hUser32Hid            DQ 0
g_pfnGetAsyncKeyState   DQ 0
g_pfnGetCursorPos       DQ 0

.CONST
szUser32Hid             DB "user32.dll", 0
szGetAsyncKeyState      DB "GetAsyncKeyState", 0
szGetCursorPos          DB "GetCursorPos", 0

; ==============================================================================
; Code Section
; ==============================================================================
.CODE

; ------------------------------------------------------------------------------
; uint64_t RGIEHidSeedInit(void)
; Resolves GetAsyncKeyState and GetCursorPos without static user32.lib dependency
; and seeds volatile RAM entropy pool from RDTSC + QPC.
; Returns: RAX = initial 64-bit volatile entropy seed
; ------------------------------------------------------------------------------
RGIEHidSeedInit PROC FRAME
    sub     rsp, 40
    .allocstack 40
    .endprolog

    lea     rcx, szUser32Hid
    call    LoadLibraryA
    test    rax, rax
    jz      @SeedPool

    mov     QWORD PTR [g_hUser32Hid], rax

    mov     rcx, rax
    lea     rdx, szGetAsyncKeyState
    call    GetProcAddress
    mov     QWORD PTR [g_pfnGetAsyncKeyState], rax

    mov     rcx, QWORD PTR [g_hUser32Hid]
    lea     rdx, szGetCursorPos
    call    GetProcAddress
    mov     QWORD PTR [g_pfnGetCursorPos], rax

@SeedPool:
    call    RGIEHidHarvestEntropy64
    add     rsp, 40
    ret
RGIEHidSeedInit ENDP

; ------------------------------------------------------------------------------
; uint64_t RGIEHidHarvestEntropy64(void)
; Mixes live RDTSC + QPC + GetCursorPos coordinates via SplitMix64/Murmur3 finalizer
; into g_RollingEntropyPool (RAM-only, zero disk I/O).
; Returns: RAX = 64-bit whitened entropy value
; ------------------------------------------------------------------------------
RGIEHidHarvestEntropy64 PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 48                 ; 32 shadow + QPC (8) + POINT (8)
    .allocstack 48
    .endprolog

    ; Sample QPC at [rsp + 32]
    lea     rcx, [rsp + 32]
    call    QueryPerformanceCounter

    ; Sample hardware TSC
    rdtsc
    shl     rdx, 32
    or      rax, rdx                ; RAX = 64-bit RDTSC
    mov     rbx, rax
    xor     rbx, QWORD PTR [rsp + 32] ; Mix QPC ticks

    ; Sample live cursor coordinates if user32 resolved
    mov     QWORD PTR [rsp + 40], 0
    mov     rax, QWORD PTR [g_pfnGetCursorPos]
    test    rax, rax
    jz      @MixPool
    lea     rcx, [rsp + 40]         ; POINT { LONG x; LONG y; }
    call    rax
    xor     rbx, QWORD PTR [rsp + 40]

@MixPool:
    ; Fold into rolling RAM-only pool using SplitMix64 mixing steps
    mov     rax, QWORD PTR [g_RollingEntropyPool]
    mov     r10, 9E3779B97F4A7C15h
    add     rax, r10
    xor     rax, rbx

    mov     rdx, rax
    shr     rdx, 30
    xor     rax, rdx
    mov     r10, 0BF58476D1CE4E5B9h
    imul    rax, r10

    mov     rdx, rax
    shr     rdx, 27
    xor     rax, rdx
    mov     r10, 94D049BB133111EBh
    imul    rax, r10

    mov     rdx, rax
    shr     rdx, 31
    xor     rax, rdx

    mov     QWORD PTR [g_RollingEntropyPool], rax

    add     rsp, 48
    pop     rbx
    ret
RGIEHidHarvestEntropy64 ENDP

; ------------------------------------------------------------------------------
; uint32_t RGIEHidPollInteractiveControl(void)
; Non-blocking mid-batch poll for:
;   - Bit 0 (1): VK_ESCAPE pressed -> immediate mid-batch generation abort
;   - Bit 1 (2): Interactive input active (LBUTTON/SHIFT/CTRL or cursor delta) -> boost
;   - Bit 2 (4): Cursor moved since last poll
; Also harvests live HID timing jitter into g_RollingEntropyPool.
; Returns: EAX = bitmask of CTRL_FLAG_*
; ------------------------------------------------------------------------------
RGIEHidPollInteractiveControl PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    sub     rsp, 40                 ; 32 shadow + POINT (8)
    .allocstack 40
    .endprolog

    xor     ebx, ebx                ; EBX = control bitmask
    mov     rsi, QWORD PTR [g_pfnGetAsyncKeyState]
    test    rsi, rsi
    jz      @CheckCursor

    ; Check VK_ESCAPE (high bit 0x8000 = currently down)
    mov     ecx, VK_ESCAPE
    call    rsi
    test    ax, 8000h
    jz      @CheckBoostKeys
    or      ebx, CTRL_FLAG_ABORT_REQUESTED

@CheckBoostKeys:
    mov     ecx, VK_LBUTTON
    call    rsi
    test    ax, 8000h
    jnz     @SetBoost

    mov     ecx, VK_SHIFT
    call    rsi
    test    ax, 8000h
    jnz     @SetBoost

    mov     ecx, VK_CONTROL
    call    rsi
    test    ax, 8000h
    jz      @CheckCursor

@SetBoost:
    or      ebx, CTRL_FLAG_INTERACTIVE_BOOST

@CheckCursor:
    mov     rax, QWORD PTR [g_pfnGetCursorPos]
    test    rax, rax
    jz      @HarvestJitter

    lea     rcx, [rsp + 32]
    call    rax
    test    eax, eax
    jz      @HarvestJitter

    mov     ecx, DWORD PTR [rsp + 32]   ; x
    mov     edx, DWORD PTR [rsp + 36]   ; y

    cmp     DWORD PTR [g_HasBaselineCursor], 0
    je      @StoreBaseline

    cmp     ecx, DWORD PTR [g_LastCursorX]
    jne     @CursorChanged
    cmp     edx, DWORD PTR [g_LastCursorY]
    je      @HarvestJitter

@CursorChanged:
    or      ebx, (CTRL_FLAG_INTERACTIVE_BOOST OR CTRL_FLAG_POINTER_MOVED)

@StoreBaseline:
    mov     DWORD PTR [g_LastCursorX], ecx
    mov     DWORD PTR [g_LastCursorY], edx
    mov     DWORD PTR [g_HasBaselineCursor], 1

@HarvestJitter:
    call    RGIEHidHarvestEntropy64
    mov     eax, ebx

    add     rsp, 40
    pop     rsi
    pop     rbx
    ret
RGIEHidPollInteractiveControl ENDP

; ------------------------------------------------------------------------------
; void RGIEHidSeedScrubAndShutdown(void)
; Zero-scrubs volatile RAM entropy pool and releases user32.dll handle
; ------------------------------------------------------------------------------
RGIEHidSeedScrubAndShutdown PROC FRAME
    sub     rsp, 40
    .allocstack 40
    .endprolog

    mov     QWORD PTR [g_RollingEntropyPool], 0
    mov     DWORD PTR [g_LastCursorX], 0
    mov     DWORD PTR [g_LastCursorY], 0
    mov     DWORD PTR [g_HasBaselineCursor], 0
    mov     QWORD PTR [g_pfnGetAsyncKeyState], 0
    mov     QWORD PTR [g_pfnGetCursorPos], 0

    mov     rcx, QWORD PTR [g_hUser32Hid]
    test    rcx, rcx
    jz      @HidShutdownDone
    call    FreeLibrary
    mov     QWORD PTR [g_hUser32Hid], 0

@HidShutdownDone:
    add     rsp, 40
    ret
RGIEHidSeedScrubAndShutdown ENDP

END