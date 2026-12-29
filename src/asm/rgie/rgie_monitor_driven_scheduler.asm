; ==============================================================================
; File: src/asm/rgie/rgie_monitor_driven_scheduler.asm
; Zero-CRT x64 MASM64 Drop-In: Scanout-Coupled Token Scheduler & Frame Pacer
; Dependencies: kernel32.lib only (dynamically resolves user32.dll, dwmapi.dll, gdi32.dll)
; ==============================================================================

OPTION CASEMAP:NONE

EXTERN LoadLibraryA                 : PROC
EXTERN GetProcAddress               : PROC
EXTERN FreeLibrary                  : PROC
EXTERN QueryPerformanceFrequency    : PROC
EXTERN QueryPerformanceCounter      : PROC
EXTERN Sleep                        : PROC

PUBLIC RGIESchedulerInit
PUBLIC RGIESchedulerBeginFrame
PUBLIC RGIESchedulerHasFrameBudget
PUBLIC RGIESchedulerEndFrameSync
PUBLIC RGIESchedulerGetMetrics
PUBLIC RGIESchedulerShutdown

; ==============================================================================
; Win32 / DWM / D3DKMT Constants & Offsets
; ==============================================================================
ENUM_CURRENT_SETTINGS           EQU -1

; DEVMODEW x64 layout (220 bytes minimum; allocate 256 bytes zeroed):
; dmSize (WORD)         -> offset 68 (220)
; dmPelsWidth (DWORD)   -> offset 172
; dmPelsHeight (DWORD)  -> offset 176
; dmDisplayFrequency    -> offset 184
SIZEOF_DEVMODEW                 EQU 256
OFF_DEVMODE_SIZE                EQU 68
OFF_DEVMODE_WIDTH               EQU 172
OFF_DEVMODE_HEIGHT              EQU 176
OFF_DEVMODE_REFRESH             EQU 184

; D3DKMT_GETSCANLINE (16 bytes):
; D3DKMT_HANDLE hAdapter        -> 0 (4 bytes)
; D3DDDI_VIDEO_PRESENT_SOURCE_ID VidPnSourceId -> 4 (4 bytes)
; BOOLEAN InVerticalBlank       -> 8 (4 bytes padded)
; UINT ScanLine                 -> 12 (4 bytes)
SIZEOF_D3DKMT_GETSCANLINE       EQU 16

; RGIE_SCHEDULER_METRICS (64 bytes)
; uint32_t DisplayWidth         -> 0
; uint32_t DisplayHeight        -> 4
; uint32_t RefreshHz            -> 8
; uint32_t DwmActive            -> 12
; uint64_t QpcFrequency         -> 16
; uint64_t FramePeriodTicks     -> 24
; uint64_t ComputeBudgetTicks   -> 32  (e.g. 75% of scanout frame period)
; uint64_t FrameStartTick       -> 40
; uint64_t CompletedFrames      -> 48
; uint64_t BudgetOverruns       -> 56

; ==============================================================================
; Data & Constants
; ==============================================================================
.DATA
ALIGN 16
g_DisplayWidth          DD 1920
g_DisplayHeight         DD 1080
g_RefreshHz             DD 60
g_DwmActive             DD 0
g_BudgetPermille        DD 750              ; 75.0% of scanout interval reserved for compute
g_QpcFreq               DQ 10000000
g_FramePeriodTicks      DQ 166666
g_ComputeBudgetTicks    DQ 125000
g_FrameStartTick        DQ 0
g_CompletedFrames       DQ 0
g_BudgetOverruns        DQ 0

g_hUser32               DQ 0
g_hDwmapi               DQ 0
g_hGdi32                DQ 0
g_pfnDwmFlush           DQ 0
g_pfnD3DKMTGetScanLine  DQ 0

.CONST
szUser32                DB "user32.dll", 0
szEnumDisplaySettingsW  DB "EnumDisplaySettingsW", 0
szDwmapi                DB "dwmapi.dll", 0
szDwmFlush              DB "DwmFlush", 0
szGdi32                 DB "gdi32.dll", 0
szD3DKMTGetScanLine     DB "D3DKMTGetScanLine", 0

; ==============================================================================
; Code Section
; ==============================================================================
.CODE

; ------------------------------------------------------------------------------
; uint32_t RGIESchedulerInit(uint32_t budgetPermille)
; ECX = compute budget fraction in permille (100..950; default 750 if 0)
; Probes primary monitor resolution & refresh rate (e.g. 3840x2160 @ 144 Hz),
; locks QPC frequency, and resolves DwmFlush + D3DKMTGetScanLine.
; Returns: EAX = detected RefreshHz
; ------------------------------------------------------------------------------
RGIESchedulerInit PROC FRAME
    push    rbx
    .pushreg rbx
    push    rdi
    .pushreg rdi
    sub     rsp, 312                ; 32 shadow + 256 DEVMODEW + 24 align
    .allocstack 312
    .endprolog

    ; Clamp budgetPermille to [100..950]
    test    ecx, ecx
    jz      @UseDefaultPermille
    cmp     ecx, 100
    jb      @ClampMinPermille
    cmp     ecx, 950
    ja      @ClampMaxPermille
    mov     DWORD PTR [g_BudgetPermille], ecx
    jmp     @InitQpc
@ClampMinPermille:
    mov     DWORD PTR [g_BudgetPermille], 100
    jmp     @InitQpc
@ClampMaxPermille:
    mov     DWORD PTR [g_BudgetPermille], 950
    jmp     @InitQpc
@UseDefaultPermille:
    mov     DWORD PTR [g_BudgetPermille], 750

@InitQpc:
    lea     rcx, [g_QpcFreq]
    call    QueryPerformanceFrequency

    ; Zero-initialize DEVMODEW at [rsp + 32]
    lea     rdi, [rsp + 32]
    xor     eax, eax
    mov     ecx, 32                 ; 256 bytes
    rep     stosq
    mov     WORD PTR [rsp + 32 + OFF_DEVMODE_SIZE], 220

    ; Load user32.dll -> EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm)
    lea     rcx, szUser32
    call    LoadLibraryA
    test    rax, rax
    jz      @ComputePeriods
    mov     QWORD PTR [g_hUser32], rax

    mov     rcx, rax
    lea     rdx, szEnumDisplaySettingsW
    call    GetProcAddress
    test    rax, rax
    jz      @ComputePeriods

    xor     ecx, ecx                ; lpszDeviceName = NULL (primary display)
    mov     edx, ENUM_CURRENT_SETTINGS
    lea     r8, [rsp + 32]
    call    rax
    test    eax, eax
    jz      @ComputePeriods

    mov     eax, DWORD PTR [rsp + 32 + OFF_DEVMODE_WIDTH]
    test    eax, eax
    jz      @CheckHeight
    mov     DWORD PTR [g_DisplayWidth], eax
@CheckHeight:
    mov     eax, DWORD PTR [rsp + 32 + OFF_DEVMODE_HEIGHT]
    test    eax, eax
    jz      @CheckHz
    mov     DWORD PTR [g_DisplayHeight], eax
@CheckHz:
    mov     eax, DWORD PTR [rsp + 32 + OFF_DEVMODE_REFRESH]
    cmp     eax, 24
    jb      @ComputePeriods
    mov     DWORD PTR [g_RefreshHz], eax

@ComputePeriods:
    ; FramePeriodTicks = g_QpcFreq / g_RefreshHz
    mov     rax, QWORD PTR [g_QpcFreq]
    xor     edx, edx
    mov     ecx, DWORD PTR [g_RefreshHz]
    div     rcx
    mov     QWORD PTR [g_FramePeriodTicks], rax

    ; ComputeBudgetTicks = (FramePeriodTicks * g_BudgetPermille) / 1000
    mov     ecx, DWORD PTR [g_BudgetPermille]
    mul     rcx
    mov     rcx, 1000
    div     rcx
    mov     QWORD PTR [g_ComputeBudgetTicks], rax

    ; Resolve DwmFlush from dwmapi.dll
    lea     rcx, szDwmapi
    call    LoadLibraryA
    test    rax, rax
    jz      @ProbeGdi
    mov     QWORD PTR [g_hDwmapi], rax
    mov     rcx, rax
    lea     rdx, szDwmFlush
    call    GetProcAddress
    mov     QWORD PTR [g_pfnDwmFlush], rax
    test    rax, rax
    setnz   bl
    movzx   ebx, bl
    mov     DWORD PTR [g_DwmActive], ebx

@ProbeGdi:
    ; Resolve D3DKMTGetScanLine from gdi32.dll
    lea     rcx, szGdi32
    call    LoadLibraryA
    test    rax, rax
    jz      @InitDone
    mov     QWORD PTR [g_hGdi32], rax
    mov     rcx, rax
    lea     rdx, szD3DKMTGetScanLine
    call    GetProcAddress
    mov     QWORD PTR [g_pfnD3DKMTGetScanLine], rax

@InitDone:
    mov     eax, DWORD PTR [g_RefreshHz]
    add     rsp, 312
    pop     rdi
    pop     rbx
    ret
RGIESchedulerInit ENDP

; ------------------------------------------------------------------------------
; uint64_t RGIESchedulerBeginFrame(void)
; Stamps frame start QPC tick and returns it in RAX
; ------------------------------------------------------------------------------
RGIESchedulerBeginFrame PROC FRAME
    sub     rsp, 40
    .allocstack 40
    .endprolog

    lea     rcx, [g_FrameStartTick]
    call    QueryPerformanceCounter
    mov     rax, QWORD PTR [g_FrameStartTick]

    add     rsp, 40
    ret
RGIESchedulerBeginFrame ENDP

; ------------------------------------------------------------------------------
; uint32_t RGIESchedulerHasFrameBudget(void)
; Checks if elapsed QPC ticks since RGIESchedulerBeginFrame < ComputeBudgetTicks.
; Returns: EAX = 1 if compute budget remains, 0 if frame deadline reached
; ------------------------------------------------------------------------------
RGIESchedulerHasFrameBudget PROC FRAME
    sub     rsp, 56                 ; 32 shadow + 8 current QPC + 16 align
    .allocstack 56
    .endprolog

    lea     rcx, [rsp + 32]
    call    QueryPerformanceCounter

    mov     rax, QWORD PTR [rsp + 32]
    sub     rax, QWORD PTR [g_FrameStartTick]
    cmp     rax, QWORD PTR [g_ComputeBudgetTicks]
    setb    al
    movzx   eax, al

    add     rsp, 56
    ret
RGIESchedulerHasFrameBudget ENDP

; ------------------------------------------------------------------------------
; uint32_t RGIESchedulerEndFrameSync(uint32_t waitForScanout)
; ECX = non-zero to pace against DwmFlush / spin-yield to frame period end
; Records overrun if elapsed > FramePeriodTicks, increments CompletedFrames
; Returns: EAX = 1 if frame completed within budget, 0 if frame overran scanout period
; ------------------------------------------------------------------------------
RGIESchedulerEndFrameSync PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    sub     rsp, 56                 ; 32 shadow + 8 nowQPC + 16 align
    .allocstack 56
    .endprolog

    mov     ebx, ecx

    lea     rcx, [rsp + 32]
    call    QueryPerformanceCounter

    mov     rax, QWORD PTR [rsp + 32]
    sub     rax, QWORD PTR [g_FrameStartTick]

    xor     esi, esi                ; ESI = 1 if within budget, 0 if overrun
    cmp     rax, QWORD PTR [g_FramePeriodTicks]
    jbe     @WithinBudget
    lock inc QWORD PTR [g_BudgetOverruns]
    jmp     @MaybeSyncScanout

@WithinBudget:
    mov     esi, 1

@MaybeSyncScanout:
    test    ebx, ebx
    jz      @CommitFrame

    ; Prefer DwmFlush() when DWM compositor is active
    mov     rax, QWORD PTR [g_pfnDwmFlush]
    test    rax, rax
    jz      @FallbackQpcPace
    call    rax
    test    eax, eax
    jz      @CommitFrame
@FallbackQpcPace:
    ; Spin-yield until FrameStartTick + FramePeriodTicks
    lea     rcx, [rsp + 32]
    call    QueryPerformanceCounter
    mov     rax, QWORD PTR [rsp + 32]
    sub     rax, QWORD PTR [g_FrameStartTick]
    cmp     rax, QWORD PTR [g_FramePeriodTicks]
    jae     @CommitFrame
    pause
    jmp     @FallbackQpcPace
@CommitFrame:
    lock inc QWORD PTR [g_CompletedFrames]
    mov     eax, esi
    add     rsp, 56
    pop     rsi
    pop     rbx
    ret
RGIESchedulerEndFrameSync ENDP

; ------------------------------------------------------------------------------
; void RGIESchedulerGetMetrics(void* pOutMetrics64)
; RCX = pointer to 64-byte RGIE_SCHEDULER_METRICS buffer
; ------------------------------------------------------------------------------
RGIESchedulerGetMetrics PROC FRAME
    .ENDPROLOG
    test    rcx, rcx
    jz      @MetricsDone
    mov     eax, DWORD PTR [g_DisplayWidth]
    mov     DWORD PTR [rcx + 0], eax
    mov     eax, DWORD PTR [g_DisplayHeight]
    mov     DWORD PTR [rcx + 4], eax
    mov     eax, DWORD PTR [g_RefreshHz]
    mov     DWORD PTR [rcx + 8], eax
    mov     eax, DWORD PTR [g_DwmActive]
    mov     DWORD PTR [rcx + 12], eax
    mov     rax, QWORD PTR [g_QpcFreq]
    mov     QWORD PTR [rcx + 16], rax
    mov     rax, QWORD PTR [g_FramePeriodTicks]
    mov     QWORD PTR [rcx + 24], rax
    mov     rax, QWORD PTR [g_ComputeBudgetTicks]
    mov     QWORD PTR [rcx + 32], rax
    mov     rax, QWORD PTR [g_FrameStartTick]
    mov     QWORD PTR [rcx + 40], rax
    mov     rax, QWORD PTR [g_CompletedFrames]
    mov     QWORD PTR [rcx + 48], rax
    mov     rax, QWORD PTR [g_BudgetOverruns]
    mov     QWORD PTR [rcx + 56], rax
@MetricsDone:
    ret
RGIESchedulerGetMetrics ENDP

; ------------------------------------------------------------------------------
; void RGIESchedulerShutdown(void)
; ------------------------------------------------------------------------------
RGIESchedulerShutdown PROC FRAME
    sub     rsp, 40
    .allocstack 40
    .endprolog
    mov     QWORD PTR [g_pfnDwmFlush], 0
    mov     QWORD PTR [g_pfnD3DKMTGetScanLine], 0
    mov     DWORD PTR [g_DwmActive], 0
    mov     rcx, QWORD PTR [g_hGdi32]
    test    rcx, rcx
    jz      @FreeDwm
    call    FreeLibrary
    mov     QWORD PTR [g_hGdi32], 0
@FreeDwm:
    mov     rcx, QWORD PTR [g_hDwmapi]
    test    rcx, rcx
    jz      @FreeUser
    call    FreeLibrary
    mov     QWORD PTR [g_hDwmapi], 0
@FreeUser:
    mov     rcx, QWORD PTR [g_hUser32]
    test    rcx, rcx
    jz      @SchedShutdownDone
    call    FreeLibrary
    mov     QWORD PTR [g_hUser32], 0
@SchedShutdownDone:
    add     rsp, 40
    ret
RGIESchedulerShutdown ENDP
END