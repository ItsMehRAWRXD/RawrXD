; ==============================================================================
; File: src/asm/rgie/rgie_beacon_bridge.asm
; Zero-CRT x64 MASM64 Drop-In: Beaconism Residency Policy & Pre-Warm Controller
; Dependencies: kernel32.lib only
; ==============================================================================

OPTION CASEMAP:NONE

EXTERN GetModuleHandleA         : PROC
EXTERN GetProcAddress           : PROC
EXTERN SetProcessWorkingSetSizeEx : PROC
EXTERN GetCurrentProcess        : PROC

PUBLIC RGIEBeaconInit
PUBLIC RGIEBeaconSignalState
PUBLIC RGIEBeaconQueryBudget
PUBLIC RGIEBeaconPurgeRange

; ==============================================================================
; Beacon States & Constants
; ==============================================================================
BEACON_STATE_IDLE               EQU 0       ; Flush-on-idle: minimal RAM ceiling, immediate discard
BEACON_STATE_ACTIVE             EQU 1       ; Hold-on-active: pre-warm RAM + dual-GPU VRAM staging
BEACON_STATE_PRESSURE           EQU 2       ; Thermal/VRAM pressure: aggressive eviction

QUOTA_FLAG_HARD_LIMIT           EQU 00000001h

; BEACON_TELEMETRY_SNAPSHOT (64 bytes)
; uint32_t CurrentState         -> 0
; uint32_t SplitBasisPoints     -> 4
; uint64_t ActiveRamCeiling     -> 8
; uint64_t IdleRamCeiling       -> 16
; uint64_t CurrentRamCeiling    -> 24
; uint64_t PrimaryVramStage     -> 32
; uint64_t SecondaryVramStage   -> 40
; uint64_t PurgeCount           -> 48
; uint64_t PurgedBytesTotal     -> 56

; ==============================================================================
; Data Section
; ==============================================================================
.DATA
ALIGN 16
g_CurrentState          DD BEACON_STATE_IDLE
g_SplitBasisPoints      DD 10000
g_ActiveRamCeiling      DQ 17179869184      ; 16 GiB default active pre-warm ceiling
g_IdleRamCeiling        DQ 268435456        ; 256 MiB default idle ceiling
g_CurrentRamCeiling     DQ 268435456
g_PrimaryVramStage      DQ 0
g_SecondaryVramStage    DQ 0
g_PurgeCount            DQ 0
g_PurgedBytesTotal      DQ 0
g_pfnDiscardVM          DQ 0

.CONST
szKernel32              DB "kernel32.dll", 0
szDiscardVirtualMemory  DB "DiscardVirtualMemory", 0

; ==============================================================================
; Code Section
; ==============================================================================
.CODE

; ------------------------------------------------------------------------------
; void RGIEBeaconInit(uint64_t activeRamBytes, uint64_t idleRamBytes,
;                     uint64_t totalVramBytes, uint32_t splitBasisPoints)
; RCX = activeRamBytes, RDX = idleRamBytes, R8 = totalVramBytes, R9D = splitBasisPoints
; ------------------------------------------------------------------------------
RGIEBeaconInit PROC FRAME
    sub     rsp, 40
    .allocstack 40
    .endprolog

    test    rcx, rcx
    jz      @SkipActive
    mov     QWORD PTR [g_ActiveRamCeiling], rcx
@SkipActive:
    test    rdx, rdx
    jz      @SkipIdle
    mov     QWORD PTR [g_IdleRamCeiling], rdx
@SkipIdle:
    cmp     r9d, 10000
    ja      @ClampBps
    mov     DWORD PTR [g_SplitBasisPoints], r9d
    jmp     @CalcVramStage
@ClampBps:
    mov     DWORD PTR [g_SplitBasisPoints], 10000

@CalcVramStage:
    ; PrimaryVramStage = (totalVramBytes * splitBasisPoints) / 10000
    mov     rax, r8
    mov     ecx, DWORD PTR [g_SplitBasisPoints]
    mul     rcx
    mov     rcx, 10000
    div     rcx
    mov     QWORD PTR [g_PrimaryVramStage], rax

    ; SecondaryVramStage = totalVramBytes - PrimaryVramStage
    mov     rcx, r8
    sub     rcx, rax
    mov     QWORD PTR [g_SecondaryVramStage], rcx

    ; Resolve DiscardVirtualMemory dynamically (Win8.1 / Win10 / Win11)
    lea     rcx, szKernel32
    call    GetModuleHandleA
    test    rax, rax
    jz      @SetInitialState
    mov     rcx, rax
    lea     rdx, szDiscardVirtualMemory
    call    GetProcAddress
    mov     QWORD PTR [g_pfnDiscardVM], rax

@SetInitialState:
    mov     DWORD PTR [g_CurrentState], BEACON_STATE_IDLE
    mov     rax, QWORD PTR [g_IdleRamCeiling]
    mov     QWORD PTR [g_CurrentRamCeiling], rax

    add     rsp, 40
    ret
RGIEBeaconInit ENDP

; ------------------------------------------------------------------------------
; uint64_t RGIEBeaconSignalState(uint32_t newState)
; ECX = BEACON_STATE_IDLE (0), BEACON_STATE_ACTIVE (1), or BEACON_STATE_PRESSURE (2)
; Returns: RAX = active RAM ceiling in bytes after state transition
; ------------------------------------------------------------------------------
RGIEBeaconSignalState PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 32
    .allocstack 32
    .endprolog

    mov     ebx, ecx
    mov     DWORD PTR [g_CurrentState], ebx

    cmp     ebx, BEACON_STATE_ACTIVE
    je      @ActivateHoldPolicy

    ; IDLE or PRESSURE -> Flip to flush-on-idle ceiling and trim working set
    mov     rax, QWORD PTR [g_IdleRamCeiling]
    cmp     ebx, BEACON_STATE_PRESSURE
    jne     @ApplyCeiling
    shr     rax, 1                  ; Halve idle ceiling under pressure

@ApplyCeiling:
    mov     QWORD PTR [g_CurrentRamCeiling], rax

    ; Hint OS to trim excess working set pages cleanly
    call    GetCurrentProcess
    mov     rcx, rax
    mov     rdx, -1                 ; (SIZE_T)-1 triggers working-set empty/trim
    mov     r8, -1
    xor     r9d, r9d
    call    SetProcessWorkingSetSizeEx

    mov     rax, QWORD PTR [g_CurrentRamCeiling]
    jmp     @Done

@ActivateHoldPolicy:
    ; ACTIVE -> Flip to hold-on-active pre-warm RAM ceiling
    mov     rax, QWORD PTR [g_ActiveRamCeiling]
    mov     QWORD PTR [g_CurrentRamCeiling], rax

@Done:
    add     rsp, 32
    pop     rbx
    ret
RGIEBeaconSignalState ENDP

; ------------------------------------------------------------------------------
; void RGIEBeaconQueryBudget(void* pSnapshot64)
; RCX = pointer to 64-byte BEACON_TELEMETRY_SNAPSHOT buffer
; ------------------------------------------------------------------------------
RGIEBeaconQueryBudget PROC FRAME
    .ENDPROLOG
    test    rcx, rcx
    jz      @Ret

    mov     eax, DWORD PTR [g_CurrentState]
    mov     DWORD PTR [rcx + 0], eax
    mov     eax, DWORD PTR [g_SplitBasisPoints]
    mov     DWORD PTR [rcx + 4], eax

    mov     rax, QWORD PTR [g_ActiveRamCeiling]
    mov     QWORD PTR [rcx + 8], rax
    mov     rax, QWORD PTR [g_IdleRamCeiling]
    mov     QWORD PTR [rcx + 16], rax
    mov     rax, QWORD PTR [g_CurrentRamCeiling]
    mov     QWORD PTR [rcx + 24], rax
    mov     rax, QWORD PTR [g_PrimaryVramStage]
    mov     QWORD PTR [rcx + 32], rax
    mov     rax, QWORD PTR [g_SecondaryVramStage]
    mov     QWORD PTR [rcx + 40], rax
    mov     rax, QWORD PTR [g_PurgeCount]
    mov     QWORD PTR [rcx + 48], rax
    mov     rax, QWORD PTR [g_PurgedBytesTotal]
    mov     QWORD PTR [rcx + 56], rax

@Ret:
    ret
RGIEBeaconQueryBudget ENDP

; ------------------------------------------------------------------------------
; uint32_t RGIEBeaconPurgeRange(void* pBaseAddr, uint64_t byteLength)
; RCX = page-aligned base pointer, RDX = byte length
; Evicts cache lines via CLFLUSHOPT and calls DiscardVirtualMemory if in IDLE/PRESSURE
; Returns: EAX = 0 on success, 1 on invalid args
; ------------------------------------------------------------------------------
RGIEBeaconPurgeRange PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    sub     rsp, 40
    .allocstack 40
    .endprolog

    test    rcx, rcx
    jz      @ErrArgs
    test    rdx, rdx
    jz      @ErrArgs

    mov     rbx, rcx                ; RBX = base ptr
    mov     rsi, rdx                ; RSI = length

    ; Flush cache lines across range (64-byte stride)
    mov     rax, rbx
    lea     r8, [rbx + rsi]
@FlushLoop:
    cmp     rax, r8
    jae     @FlushFence
    clflushopt BYTE PTR [rax]
    add     rax, 64
    jmp     @FlushLoop

@FlushFence:
    sfence

    ; Only discard physical RAM pages when policy is NOT hold-on-active
    cmp     DWORD PTR [g_CurrentState], BEACON_STATE_ACTIVE
    je      @SkipDiscard

    mov     rax, QWORD PTR [g_pfnDiscardVM]
    test    rax, rax
    jz      @SkipDiscard

    mov     rcx, rbx
    mov     rdx, rsi
    call    rax

@SkipDiscard:
    lock inc QWORD PTR [g_PurgeCount]
    lock add QWORD PTR [g_PurgedBytesTotal], rsi

    xor     eax, eax
    jmp     @Epilogue

@ErrArgs:
    mov     eax, 1

@Epilogue:
    add     rsp, 40
    pop     rsi
    pop     rbx
    ret
RGIEBeaconPurgeRange ENDP

END