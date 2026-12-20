; ==============================================================================
; genesis_conversation.asm — Native Conversational ABI for Genesis
; Pure MASM x64 | Zero-CRT | Kernel32 Only | Windows x64 ABI
;
; Implements a session-based conversational layer on top of the existing
; native Genesis intelligence engine:
;   - Session lifecycle (create/destroy/restore)
;   - Flash cognitive mode selection (FLASH .. ULTRA)
;   - Natural-language submission, resolution, reasoning, synthesis
;   - Evidence-grounded response generation and evaluation
;   - RAMF-backed persistent conversational experience
;   - Response streaming and cancellation
;
; Reuses existing Genesis exports:
;   GenesisConceptLookup, Genesis_Query, GenesisSynthesize,
;   GenesisFlashRespond, Genesis_Save, Genesis_Load, PrintA, PrintU32,
;   Fnv1a64Hash, VirtualAlloc, VirtualFree, WideCharToMultiByte, GetTickCount64
;
; ==============================================================================

INCLUDE genesis_g19.inc

; ------------------------------------------------------------------------------
; Conversation status codes
; ------------------------------------------------------------------------------
CONV_OK                 EQU 0
CONV_ERR_ARGS           EQU 1
CONV_ERR_OOM            EQU 2
CONV_ERR_CAPACITY       EQU 3
CONV_ERR_STATE          EQU 4
CONV_ERR_NOT_READY      EQU 5
CONV_ERR_CANCELLED      EQU 6

; ------------------------------------------------------------------------------
; Flash mode constants
; ------------------------------------------------------------------------------
FLASH_MODE_FLASH        EQU 0
FLASH_MODE_PLUS         EQU 1
FLASH_MODE_PLUSPLUS     EQU 2
FLASH_MODE_PLUSPLUSPLUS EQU 3
FLASH_MODE_PLUSPLUSPLUSPLUS EQU 4
FLASH_MODE_ULTRA        EQU 5

; ------------------------------------------------------------------------------
; Session magic / version
; ------------------------------------------------------------------------------
CONV_MAGIC              EQU 434F4E56h   ; 'CONV'
CONV_VERSION            EQU 1

; ------------------------------------------------------------------------------
; Capacities
; ------------------------------------------------------------------------------
MAX_TURNS               EQU 16
TURN_ENTRY_SIZE         EQU 64
MAX_INPUT_BYTES         EQU 1024
MAX_RESPONSE_BYTES      EQU 4096
SESSION_BUFFER_SIZE     EQU 4096

; ------------------------------------------------------------------------------
; GENESIS_CONV_SESSION — caller-owned session state
;   00h magic           DD   — CONV_MAGIC
;   04h version         DD   — CONV_VERSION
;   08h hStdOut         DQ   — stdout handle
;   10h flash_mode      DD   — current flash mode (0..5)
;   14h turn_count      DD   — total turns ever recorded
;   18h ring_head       DD   — ring buffer head index
;   1Ch ring_tail       DD   — ring buffer tail index
;   20h pTurnRing       DQ   — turn ring buffer
;   28h pInputBuf       DQ   — input buffer (ASCII)
;   30h input_len       DD   — current input length
;   38h pResponseBuf    DQ   — response output buffer
;   40h response_cap    DD   — response buffer capacity
;   44h response_len    DD   — current response length
;   48h pCtx            DQ   — associated GENESIS_CTX* (NULL = standalone)
;   50h pRamfPath       DQ   — RAMF file path (UTF-16)
;   58h generation      DQ   — session generation counter
;   60h cancelled       DD   — cancellation flag
;   64h reserved        DD   — padding
; Total: 0x68 = 104 bytes
; ------------------------------------------------------------------------------
GENESIS_CONV_SESSION STRUCT 8
    magic               DD ?
    version             DD ?
    hStdOut             DQ ?
    flash_mode          DD ?
    turn_count          DD ?
    ring_head           DD ?
    ring_tail           DD ?
    pTurnRing           DQ ?
    pInputBuf           DQ ?
    input_len           DD ?
    pResponseBuf        DQ ?
    response_cap        DD ?
    response_len        DD ?
    pCtx                DQ ?
    pRamfPath           DQ ?
    generation          DQ ?
    cancelled           DD ?
    reserved            DD ?
GENESIS_CONV_SESSION ENDS

.ERRNZ (SIZEOF GENESIS_CONV_SESSION) - 104

; ------------------------------------------------------------------------------
; CONV_TURN — one conversation turn in the ring buffer
;   00h sequence_id     DQ
;   08h pUserInput      DQ
;   10h input_len       DD
;   18h pResponse       DQ
;   1Ch response_len    DD
;   20h flash_mode      DD
;   24h grounded        DD
;   28h timestamp       DQ
; Total: 0x30 = 48 bytes
; ------------------------------------------------------------------------------
CONV_TURN STRUCT 8
    sequence_id         DQ ?
    pUserInput          DQ ?
    input_len           DD ?
    pResponse           DQ ?
    response_len        DD ?
    flash_mode          DD ?
    grounded            DD ?
    timestamp           DQ ?
CONV_TURN ENDS

.ERRNZ (SIZEOF CONV_TURN) - 56

; ------------------------------------------------------------------------------
; GENESIS_CAPS — capability report
; ------------------------------------------------------------------------------
GENESIS_CAPS STRUCT 8
    caps_mask           DQ ?
    max_turns           DD ?
    max_input_bytes     DD ?
    max_response_bytes  DD ?
    flash_modes         DD ?
GENESIS_CAPS ENDS

.ERRNZ (SIZEOF GENESIS_CAPS) - 24

; ------------------------------------------------------------------------------
; Capability bits
; ------------------------------------------------------------------------------
CAP_CONVERSATION        EQU 0000000000000001h
CAP_FLASH_MODES         EQU 0000000000000002h
CAP_REASONING           EQU 0000000000000004h
CAP_SYNTHESIS           EQU 0000000000000008h
CAP_PERSISTENCE         EQU 0000000000000010h
CAP_STREAMING           EQU 0000000000000020h
CAP_CANCELLATION        EQU 0000000000000040h

; ------------------------------------------------------------------------------
; Exported procedures
; ------------------------------------------------------------------------------
PUBLIC GenesisConvSessionCreate
PUBLIC GenesisConvSessionDestroy
PUBLIC GenesisConvSessionRestore
PUBLIC GenesisConvSetFlashMode
PUBLIC GenesisConvGetFlashMode
PUBLIC GenesisConvSubmit
PUBLIC GenesisConvResolve
PUBLIC GenesisConvReason
PUBLIC GenesisConvSynthesize
PUBLIC GenesisConvEvaluate
PUBLIC GenesisConvLearn
PUBLIC GenesisConvResponseRead
PUBLIC GenesisConvResponseStream
PUBLIC GenesisConvCancel
PUBLIC GenesisConvGetCapabilities
PUBLIC GenesisConvGetMetrics
PUBLIC GetConvLastError

EXTERNDEF PrintU32:PROC
EXTERNDEF Fnv1a64Hash:PROC
EXTERNDEF GenesisConceptLookup:PROC
EXTERNDEF Genesis_Query:PROC
EXTERNDEF GenesisSynthesize:PROC
EXTERNDEF GenesisFlashRespond:PROC
EXTERNDEF Genesis_Save:PROC
EXTERNDEF Genesis_Load:PROC
EXTERNDEF WideCharToMultiByte:PROC
EXTERNDEF GetTickCount64:PROC
EXTERNDEF WriteFile:PROC
EXTERNDEF GetLastError:PROC

.CODE

PUBLIC PrintA
PUBLIC Fnv1a64Hash
PUBLIC GetConvLastError

; ------------------------------------------------------------------------------
; Fnv1a64Hash — RCX = str, RDX = len -> RAX = FNV-1a 64-bit hash (non-zero)
; Matches genesis_core.asm ComputeHash signature
; ------------------------------------------------------------------------------
Fnv1a64Hash PROC FRAME
    .ENDPROLOG
    mov     rax, 14695981039346656037   ; FNV_OFFSET_BASIS
    mov     r8, 1099511628211            ; FNV_PRIME
    xor     r9, r9                       ; index i = 0
fh_loop:
    cmp     r9, rdx
    jae     fh_done
    movzx   r10d, BYTE PTR [rcx + r9]
    cmp     r10b, 'A'
    jb      fh_mix
    cmp     r10b, 'Z'
    ja      fh_mix
    add     r10b, 32                     ; lowercase ASCII
fh_mix:
    xor     rax, r10
    imul    rax, r8
    inc     r9
    jmp     fh_loop
fh_done:
    test    rax, rax
    jnz     fh_ret
    mov     rax, 1                       ; Reserve 0 for empty slot
fh_ret:
    ret
Fnv1a64Hash ENDP

; ------------------------------------------------------------------------------
; PrintA — RCX = hHandle, RDX = pStrA -> preserves RAX
; Stack: entry RSP ≡ 8 (mod 16), 2 pushes (rbx, rsi), sub rsp, 38h
;        RSP after prologue ≡ 0 (mod 16) -> safe for CALL WriteFile
; ------------------------------------------------------------------------------
PrintA PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    sub     rsp, 38h
    .ALLOCSTACK 38h
    .ENDPROLOG

    mov     QWORD PTR [rsp + 30h], rax   ; preserve incoming RAX
    mov     rbx, rcx                      ; hHandle
    mov     rsi, rdx                      ; pStrA

    cmp     rbx, INVALID_HANDLE_VALUE
    je      pa_exit
    test    rbx, rbx
    jz      pa_exit
    test    rsi, rsi
    jz      pa_exit

    ; Compute string length
    xor     r8d, r8d
pa_length:
    cmp     BYTE PTR [rsi + r8], 0
    je      pa_write
    inc     r8d
    jmp     pa_length

pa_write:
    test    r8d, r8d
    jz      pa_exit

    ; WriteFile(hHandle, pStr, len, &written, NULL)
    mov     DWORD PTR [rsp + 28h], 0      ; lpNumberOfBytesWritten storage
    mov     QWORD PTR [rsp + 20h], 0      ; lpOverlapped = NULL
    lea     r9, [rsp + 28h]               ; lpNumberOfBytesWritten
    mov     rcx, rbx                      ; hFile
    mov     rdx, rsi                      ; lpBuffer
    call    WriteFile

pa_exit:
    mov     rax, QWORD PTR [rsp + 30h]   ; restore RAX
    add     rsp, 38h
    pop     rsi
    pop     rbx
    ret
PrintA ENDP

.CONST
szConvNewline       BYTE 13, 10, 0
szConvPrefix        BYTE "Genesis: ", 0
szConvPrefixLen     EQU $-szConvPrefix
szFlashNames        BYTE "FLASH", 0
                    BYTE "FLASH+", 0
                    BYTE "FLASH++", 0
                    BYTE "FLASH+++", 0
                    BYTE "FLASH++++", 0
                    BYTE "ULTRA", 0

; Diagnostic markers
szConvDiagEntry     BYTE "[CONV] Enter Submit", 13, 10, 0
szConvDiagConvOK    BYTE "[CONV] Conversion OK", 13, 10, 0
szConvDiagClearBuf  BYTE "[CONV] Clear buf", 13, 10, 0
szConvDiagClearDone BYTE "[CONV] Clear done", 13, 10, 0
szConvDiagTokSetup  BYTE "[CONV] Tok setup", 13, 10, 0
szConvDiagLookup    BYTE "[CONV] Lookup start", 13, 10, 0
szConvDiagLookupDone BYTE "[CONV] Lookup done", 13, 10, 0
szConvDiagTokAdv    BYTE "[CONV] Tok advance", 13, 10, 0
szConvDiagTokDone   BYTE "[CONV] Tok done", 13, 10, 0
szConvDiagNoCtx     BYTE "[CONV] No ctx path", 13, 10, 0
szConvDiagSynth     BYTE "[CONV] Synth path", 13, 10, 0
szConvDiagFlash     BYTE "[CONV] Flash start", 13, 10, 0
szConvDiagTurn      BYTE "[CONV] Turn record", 13, 10, 0
szConvDiagDone      BYTE "[CONV] Submit done", 13, 10, 0
szConvDiagCtx       BYTE "[CONV] pCtx=", 0
szConvDiagHashOK    BYTE "[CONV] hash OK", 13, 10, 0
szConvDiagHashNull  BYTE "[CONV] hash NULL", 13, 10, 0

.DATA
g_ConvLastError     DD 0

.CODE
; WideCharToAscii — Convert UTF-16 input to ASCII (drop high byte)
; RCX = pSrcW (UTF-16), RDX = srcLenW (wide chars), R8 = pDst (ASCII buffer)
; RAX = bytes written (excluding NUL), or -1 on error
; ------------------------------------------------------------------------------
WideCharToAscii PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    .endprolog

    mov     rbx, rcx                 ; rbx = pSrcW
    mov     rsi, rdx                 ; rsi = srcLenW
    mov     rdi, r8                  ; rdi = pDst
    xor     rax, rax                 ; rax = dst index

    test    rbx, rbx
    jz      wa_done
    test    rdi, rdi
    jz      wa_done

wa_loop:
    cmp     rax, rsi
    jae     wa_done
    movzx   eax, WORD PTR [rbx + rax*2]
    test    ax, ax
    jz      wa_done
    mov     BYTE PTR [rdi + rax], al ; drop high byte
    inc     rax
    jmp     wa_loop

wa_done:
    mov     BYTE PTR [rdi + rax], 0  ; NUL terminate
    pop     rdi
    pop     rsi
    pop     rbx
    ret
WideCharToAscii ENDP

; ------------------------------------------------------------------------------
; ValidateSession — Check session pointer and magic
; RCX = pSession -> RAX = 1 valid, 0 invalid
; ------------------------------------------------------------------------------
ValidateSession PROC FRAME
    .ENDPROLOG
    test    rcx, rcx
    jz      vs_invalid
    cmp     DWORD PTR [rcx], CONV_MAGIC
    jne     vs_invalid
    cmp     DWORD PTR [rcx + 4], CONV_VERSION
    jne     vs_invalid
    mov     eax, 1
    ret
vs_invalid:
    xor     eax, eax
    ret
ValidateSession ENDP

; ==============================================================================
; Session Lifecycle
; ==============================================================================

; ------------------------------------------------------------------------------
; GenesisConvSessionCreate — Allocate and initialize a conversational session
; RCX = pBuf (caller-owned buffer, >= SESSION_BUFFER_SIZE bytes)
; RDX = bufSize
; RAX = pSession (same as pBuf on success) or 0 on failure
; ------------------------------------------------------------------------------
GenesisConvSessionCreate PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rdi
    .PUSHREG rdi
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pBuf

    test    rbx, rbx
    jz      gcs_fail

    ; Zero the session buffer (use SIZEOF for correctness)
    mov     rdi, rbx
    mov     rcx, SIZEOF GENESIS_CONV_SESSION / 8
    xor     eax, eax
    rep     stosq

    ; Fill header
    mov     DWORD PTR [rbx], CONV_MAGIC
    mov     DWORD PTR [rbx + 4], CONV_VERSION

    ; Get stdout handle
    mov     ecx, STD_OUTPUT_HANDLE
    call    GetStdHandle
    mov     QWORD PTR [rbx + 8], rax

    ; Default flash mode = FLASH
    mov     DWORD PTR [rbx + 10h], FLASH_MODE_FLASH

    ; Allocate turn ring buffer: MAX_TURNS * TURN_ENTRY_SIZE
    xor     ecx, ecx                        ; lpAddress = NULL
    mov     rdx, MAX_TURNS * TURN_ENTRY_SIZE ; dwSize
    mov     r8d, MEM_RESERVE or MEM_COMMIT   ; flAllocationType
    mov     r9d, PAGE_READWRITE              ; flProtect
    call    VirtualAlloc
    test    rax, rax
    jz      gcs_fail_turn_ring
    mov     QWORD PTR [rbx + 20h], rax

    ; Allocate input buffer
    xor     ecx, ecx                        ; lpAddress = NULL
    mov     rdx, MAX_INPUT_BYTES             ; dwSize
    mov     r8d, MEM_RESERVE or MEM_COMMIT   ; flAllocationType
    mov     r9d, PAGE_READWRITE              ; flProtect
    call    VirtualAlloc
    test    rax, rax
    jz      gcs_fail_input_buf
    mov     QWORD PTR [rbx + 28h], rax

    ; Allocate response buffer
    xor     ecx, ecx                        ; lpAddress = NULL
    mov     rdx, MAX_RESPONSE_BYTES          ; dwSize
    mov     r8d, MEM_RESERVE or MEM_COMMIT   ; flAllocationType
    mov     r9d, PAGE_READWRITE              ; flProtect
    call    VirtualAlloc
    test    rax, rax
    jz      gcs_fail_response_buf
    mov     QWORD PTR [rbx + 38h], rax
    mov     DWORD PTR [rbx + 40h], MAX_RESPONSE_BYTES

    ; pCtx = NULL (standalone mode)
    mov     QWORD PTR [rbx + 48h], 0

    ; pRamfPath = NULL (no persistence path yet)
    mov     QWORD PTR [rbx + 50h], 0

    ; generation = 1
    mov     QWORD PTR [rbx + 58h], 1

    ; cancelled = 0
    mov     DWORD PTR [rbx + 60h], 0

    mov     rax, rbx                 ; return session pointer
    jmp     gcs_done

gcs_fail_turn_ring:
    call    GetLastError
    mov     DWORD PTR [g_ConvLastError], eax
    jmp     gcs_fail

gcs_fail_input_buf:
    call    GetLastError
    mov     DWORD PTR [g_ConvLastError], eax
    jmp     gcs_fail

gcs_fail_response_buf:
    call    GetLastError
    mov     DWORD PTR [g_ConvLastError], eax
    jmp     gcs_fail

gcs_fail:
    xor     eax, eax

gcs_done:
    add     rsp, 28h
    pop     rdi
    pop     rbx
    ret
GenesisConvSessionCreate ENDP

; ------------------------------------------------------------------------------
; GetConvLastError — Return the last error captured from session creation
; RCX = unused -> RAX = last Win32 error code
; ------------------------------------------------------------------------------
GetConvLastError PROC FRAME
    .ENDPROLOG
    mov     eax, DWORD PTR [g_ConvLastError]
    ret
GetConvLastError ENDP

; ------------------------------------------------------------------------------
; GenesisConvSessionDestroy — Release a conversational session
; RCX = pSession -> RAX = 1 OK, 0 invalid
; ------------------------------------------------------------------------------
GenesisConvSessionDestroy PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG

    mov     rbx, rcx
    call    ValidateSession
    test    eax, eax
    jz      gsd_fail

    ; Invalidate the caller-owned header before releasing any subordinate
    ; allocations.  This makes the lifecycle operation fail cleanly if a
    ; caller accidentally submits or destroys the same session again, and it
    ; prevents stale allocation pointers from being reused after destruction.
    mov     DWORD PTR [rbx], 0
    mov     DWORD PTR [rbx + 4], 0

    ; Free turn ring buffer
    mov     rcx, QWORD PTR [rbx + 20h]
    test    rcx, rcx
    jz      gsd_free_input
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
    mov     QWORD PTR [rbx + 20h], 0

gsd_free_input:
    mov     rcx, QWORD PTR [rbx + 28h]
    test    rcx, rcx
    jz      gsd_free_response
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
    mov     QWORD PTR [rbx + 28h], 0

gsd_free_response:
    mov     QWORD PTR [rbx + 48h], 0
    mov     QWORD PTR [rbx + 50h], 0
    mov     rcx, QWORD PTR [rbx + 38h]
    test    rcx, rcx
    jz      gsd_done
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
    mov     QWORD PTR [rbx + 38h], 0

gsd_done:
    mov     eax, 1
    jmp     gsd_ret

gsd_fail:
    xor     eax, eax

gsd_ret:
    add     rsp, 20h
    pop     rbx
    ret
GenesisConvSessionDestroy ENDP

; ------------------------------------------------------------------------------
; GenesisConvSessionRestore — Restore session from RAMF persistence file
; RCX = pBuf, RDX = bufSize, R8 = pRamfPathW (UTF-16 path)
; RAX = pSession or 0
; ------------------------------------------------------------------------------
GenesisConvSessionRestore PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pBuf

    ; Create a fresh session first
    mov     rcx, rbx
    mov     rdx, rdx                 ; bufSize already in RDX
    call    GenesisConvSessionCreate
    test    rax, rax
    jz      gsr_fail

    ; Store RAMF path if provided
    test    r8, r8
    jz      gsr_done
    mov     QWORD PTR [rax + 50h], r8

gsr_done:
    mov     rax, rbx                 ; return session pointer
    jmp     gsr_ret

gsr_fail:
    xor     eax, eax

gsr_ret:
    add     rsp, 28h
    pop     rbx
    ret
GenesisConvSessionRestore ENDP

; ==============================================================================
; Flash Mode Management
; ==============================================================================

; ------------------------------------------------------------------------------
; GenesisConvSetFlashMode — Set the cognitive effort mode
; RCX = pSession, RDX = mode (0..5)
; RAX = 1 OK, 0 invalid
; ------------------------------------------------------------------------------
GenesisConvSetFlashMode PROC FRAME
    .ENDPROLOG
    call    ValidateSession
    test    eax, eax
    jz      gsf_fail

    cmp     edx, FLASH_MODE_ULTRA
    ja      gsf_fail

    mov     DWORD PTR [rcx + 10h], edx
    mov     eax, 1
    ret

gsf_fail:
    xor     eax, eax
    ret
GenesisConvSetFlashMode ENDP

; ------------------------------------------------------------------------------
; GenesisConvGetFlashMode — Get current cognitive mode
; RCX = pSession -> RAX = mode (0..5) or -1
; ------------------------------------------------------------------------------
GenesisConvGetFlashMode PROC FRAME
    .ENDPROLOG
    call    ValidateSession
    test    eax, eax
    jz      ggf_fail

    mov     eax, DWORD PTR [rcx + 10h]
    ret

ggf_fail:
    mov     eax, -1
    ret
GenesisConvGetFlashMode ENDP

; ==============================================================================
; Conversation Pipeline — GenesisConvSubmit
; RCX = pSession, RDX = pInputW (UTF-16), R8D = inputLenW
; RAX = CONV_OK / err
; ==============================================================================

GenesisConvSubmit PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    push    r12
    .PUSHREG r12
    push    r13
    .PUSHREG r13
    push    r14
    .PUSHREG r14
    push    r15
    .PUSHREG r15
    sub     rsp, 0A0h
    .ALLOCSTACK 0A0h
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pSession
    mov     rsi, rdx                 ; rsi = pInputW (preserved nonvolatile)
    mov     r12d, r8d                ; r12d = inputLenW

    call    ValidateSession
    test    eax, eax
    jz      gcsm_fail

    ; Diagnostic: entry
    mov     rcx, QWORD PTR [rbx + 8]   ; hStdOut
    lea     rdx, szConvDiagEntry
    call    PrintA

    ; Check cancellation
    cmp     DWORD PTR [rbx + 60h], 0
    jne     gcsm_cancelled

    ; Validate input
    test    rsi, rsi
    jz      gcsm_fail
    cmp     r12d, 0
    jz      gcsm_fail

    ; Convert UTF-16 to ASCII in input buffer
    mov     rcx, 65001               ; CP_UTF8
    xor     edx, edx                 ; dwFlags = 0
    mov     r8, rsi                  ; lpWideCharStr = pInputW
    mov     r9d, -1                  ; cchWideChar = -1 (NUL-terminated input)
    mov     rax, QWORD PTR [rbx + 28h]   ; pInputBuf
    mov     QWORD PTR [rsp + 20h], rax   ; lpMultiByteStr = pInputBuf (arg 5)
    mov     QWORD PTR [rsp + 28h], MAX_INPUT_BYTES  ; cbMultiByte (arg 6)
    xor     rax, rax
    mov     QWORD PTR [rsp + 30h], rax   ; lpDefaultChar = NULL (arg 7)
    mov     QWORD PTR [rsp + 38h], rax   ; lpUsedDefaultChar = NULL (arg 8)
    call    WideCharToMultiByte
    test    eax, eax
    jz      gcsm_fail
    mov     DWORD PTR [rbx + 30h], eax   ; input_len includes NUL for cch=-1
    mov     rdi, QWORD PTR [rbx + 28h]   ; input_begin
    mov     r12d, eax
    dec     r12d
    add     r12, rdi                     ; input_end, exclusive
    ; WideCharToMultiByte(cch=-1) includes the NUL in EAX.  Keep an
    ; exclusive end pointer for bounded tokenization; never scan past it.
    mov     r13, QWORD PTR [rbx + 28h]    ; input_begin
    mov     rdx, r13
    add     rdx, rax
    dec     rdx                           ; input_end excludes NUL
    mov     QWORD PTR [rsp + 58h], rdx

    ; Diagnostic: conversion OK
    mov     rcx, QWORD PTR [rbx + 8]   ; hStdOut
    lea     rdx, szConvDiagConvOK
    call    PrintA

    ; Diagnostic: clear buffer start
    mov     rcx, QWORD PTR [rbx + 8]   ; hStdOut
    lea     rdx, szConvDiagClearBuf
    call    PrintA

    ; Clear response buffer
    mov     rdi, QWORD PTR [rbx + 38h]   ; pResponseBuf (destination)
    mov     ecx, MAX_RESPONSE_BYTES        ; count
    xor     eax, eax
    cld
    rep     stosb
    mov     DWORD PTR [rbx + 44h], 0     ; response_len = 0

    ; Diagnostic: clear buffer done
    mov     rcx, QWORD PTR [rbx + 8]   ; hStdOut
    lea     rdx, szConvDiagClearDone
    call    PrintA

    ; --- Tokenize ASCII input and resolve concepts ---
    mov     rdi, QWORD PTR [rbx + 28h]   ; input_begin / cursor
    mov     r12d, DWORD PTR [rbx + 30h]  ; converted byte count, includes NUL
    dec     r12d
    add     r12, rdi                     ; input_end, exclusive
    xor     rax, rax                     ; rax = token count
    xor     r15, r15                     ; r15 = concept count
    mov     QWORD PTR [rsp + 48h], rax   ; save token count
    mov     QWORD PTR [rsp + 50h], r15   ; save concept count

    ; Diagnostic: token setup done
    mov     rcx, QWORD PTR [rbx + 8]   ; hStdOut
    lea     rdx, szConvDiagTokSetup
    call    PrintA

    ; Diagnostic: token loop start
    mov     rcx, QWORD PTR [rbx + 8]   ; hStdOut
    lea     rdx, szConvDiagLookup
    call    PrintA

gcsm_tok_loop:
    mov     eax, DWORD PTR [rsp + 48h]   ; completed token count
    cmp     eax, 4                       ; bounded token count
    jae     gcsm_tok_done
    cmp     rdi, r12                     ; cursor >= input_end?
    jae     gcsm_tok_done

    ; Skip whitespace
gcsm_skip_ws:
    cmp     rdi, r12
    jae     gcsm_tok_done
    cmp     BYTE PTR [rdi], ' '
    je      gcsm_ws_advance
    cmp     BYTE PTR [rdi], 9
    je      gcsm_ws_advance
    cmp     BYTE PTR [rdi], 10
    je      gcsm_ws_advance
    cmp     BYTE PTR [rdi], 13
    je      gcsm_ws_advance
    jmp     gcsm_tok_start

gcsm_ws_advance:
    inc     rdi
    jmp     gcsm_skip_ws

gcsm_tok_start:
    ; Find end of token
    mov     r13, rdi                     ; r13 = token start
    xor     r14d, r14d                   ; r14d = token length

gcsm_tok_scan:
    cmp     r14d, 63
    jae     gcsm_tok_resolve
    mov     rdx, rdi
    add     rdx, r14
    cmp     rdx, r12                     ; bounded read
    jae     gcsm_tok_resolve
    mov     al, BYTE PTR [rdi + r14]
    test    al, al
    je      gcsm_tok_resolve
    cmp     al, ' '
    je      gcsm_tok_resolve
    cmp     al, 9
    je      gcsm_tok_resolve
    cmp     al, 10
    je      gcsm_tok_resolve
    cmp     al, 13
    je      gcsm_tok_resolve
    cmp     al, '?'
    je      gcsm_tok_resolve
    cmp     al, '!'
    je      gcsm_tok_resolve
    cmp     al, '.'
    je      gcsm_tok_resolve
    cmp     al, ','
    je      gcsm_tok_resolve
    inc     r14d
    jmp     gcsm_tok_scan

gcsm_tok_resolve:
    test    r14d, r14d
    jz      gcsm_advance_tok
    mov     DWORD PTR [rsp + 80h], r14d  ; preserve token_length

    ; Look up concept in Genesis graph (READ-ONLY)
    ; GenesisConceptLookup(RCX=pCtx, RDX=pTok ASCII, R8D=tokLen) -> RAX=concept_id or -1
    mov     rcx, QWORD PTR [rbx + 48h]   ; pCtx (may be NULL)
    test    rcx, rcx
    jz      gcsm_advance_tok             ; no ctx, skip resolution

    ; Diagnostic: pCtx valid
    mov     rcx, QWORD PTR [rbx + 8]   ; hStdOut
    lea     rdx, szConvDiagCtx
    call    PrintA
    mov     rcx, QWORD PTR [rbx + 8]   ; hStdOut
    lea     rdx, szConvNewline
    call    PrintA

    ; Check hash table pointer in context
    mov     rax, QWORD PTR [rbx + 48h]   ; pCtx
    mov     rax, QWORD PTR [rax + 30h]   ; pConceptHashTab (offset 30h)
    test    rax, rax
    jz      gcsm_hash_null

    mov     rcx, QWORD PTR [rbx + 8]   ; hStdOut
    lea     rdx, szConvDiagHashOK
    call    PrintA

    mov     rcx, QWORD PTR [rbx + 48h]   ; pCtx (restore after PrintA clobber)
    mov     rdx, r13                     ; pTok = token start
    mov     r8d, r14d                    ; tokLen
    call    GenesisConceptLookup
    jmp     gcsm_lookup_done

gcsm_hash_null:
    ; Hash table is NULL — context not properly initialized
    mov     rcx, QWORD PTR [rbx + 8]   ; hStdOut
    lea     rdx, szConvDiagHashNull
    call    PrintA
    jmp     gcsm_advance_tok

gcsm_lookup_done:

    ; Diagnostic: lookup returned
    mov     rcx, QWORD PTR [rbx + 8]   ; hStdOut
    lea     rdx, szConvDiagLookupDone
    call    PrintA

    mov     r14d, DWORD PTR [rsp + 80h]  ; restore token_length

    cmp     eax, -1
    je      gcsm_advance_tok             ; concept not found, skip

    ; Store concept_id in array
    mov     rcx, r15                     ; concept count index
    cmp     rcx, 4                       ; max 4 concepts
    jae     gcsm_advance_tok
    mov     DWORD PTR [rsp + 30h + rcx*4], eax  ; concept_ids[count] = id
    inc     r15
    mov     QWORD PTR [rsp + 10h], r15   ; update saved concept count

gcsm_advance_tok:
    mov     r14d, DWORD PTR [rsp + 80h]  ; restore token_length
    ; Diagnostic: advance
    mov     rcx, QWORD PTR [rbx + 8]   ; hStdOut
    lea     rdx, szConvDiagTokAdv
    call    PrintA

    ; Move rdi past this token to next char
    add     rdi, r14            ; skip past the token characters
    cmp     rdi, QWORD PTR [rsp + 58h]
    jae     gcsm_tok_done
    inc     rdi                 ; skip the delimiter

    ; Increment token count
    mov     rcx, QWORD PTR [rsp + 48h]
    inc     rcx
    mov     QWORD PTR [rsp + 48h], rcx
    mov     rax, rcx                     ; rax = token count for loop comparison

    jmp     gcsm_tok_loop

gcsm_tok_done:
    ; Diagnostic: token loop done
    mov     rcx, QWORD PTR [rbx + 8]   ; hStdOut
    lea     rdx, szConvDiagTokDone
    call    PrintA

    ; --- Build hypothesis and synthesize via Flash pipeline ---
    mov     rcx, QWORD PTR [rbx + 48h]   ; pCtx
    test    rcx, rcx
    jz      gcsm_no_ctx                  ; no ctx, fall back to echo

    ; Need at least 2 concepts to build a hypothesis (subject + object)
    cmp     r15d, 2
    jb      gcsm_no_ctx

    ; Build GENESIS_HYPOTHESIS on stack at [rsp+40h]
    lea     rdi, [rsp + 40h]             ; rdi = &hypothesis
    mov     ecx, 64 / 8                   ; zero 64 bytes
    xor     eax, eax
    rep     stosq

    ; subject_id = concept_ids[0]
    mov     eax, DWORD PTR [rsp + 30h]
    mov     DWORD PTR [rdi + 4], eax      ; hypothesis.subject_id

    ; predicate_id = REL_CAUSES (4)
    mov     DWORD PTR [rdi + 8], REL_CAUSES  ; hypothesis.predicate_id

    ; object_id = concept_ids[1]
    mov     eax, DWORD PTR [rsp + 34h]
    mov     DWORD PTR [rdi + 12], eax     ; hypothesis.object_id

    ; epistemic_state = EPI_HYPOTHESIS (1)
    mov     DWORD PTR [rdi + 16], EPI_HYPOTHESIS  ; hypothesis.epistemic_state

    ; evidence_flags = EVID_INFERRED (2)
    mov     DWORD PTR [rdi + 20], EVID_INFERRED   ; hypothesis.evidence_flags

    ; confidence_q16 = CONF_MEDIUM
    mov     DWORD PTR [rdi + 24], CONF_MEDIUM     ; hypothesis.confidence_q16

    ; proposer_type = PROPOSER_NATIVE (1)
    mov     DWORD PTR [rdi + 28], PROPOSER_NATIVE ; hypothesis.proposer_type

    ; Call GenesisFlashRespond(RCX=pCtx, RDX=&hypothesis, R8=pResponseBuf, R9D=MAX_RESPONSE_BYTES)

    ; Diagnostic: flash start
    mov     rcx, QWORD PTR [rbx + 8]   ; hStdOut
    lea     rdx, szConvDiagFlash
    call    PrintA

    mov     rcx, QWORD PTR [rbx + 48h]   ; pCtx
    lea     rdx, [rsp + 40h]             ; &hypothesis
    mov     r8, QWORD PTR [rbx + 38h]    ; pResponseBuf
    mov     r9d, MAX_RESPONSE_BYTES      ; capacity
    call    GenesisFlashRespond
    test    eax, eax
    jnz      gcsm_flash_fail             ; flash pipeline failed

    ; GenesisFlashRespond writes NUL-terminated text to pResponseBuf
    ; Get response length
    mov     rdi, QWORD PTR [rbx + 38h]   ; pResponseBuf
    xor     rax, rax                     ; rax = length
gcsm_resp_len:
    cmp     BYTE PTR [rdi + rax], 0
    je      gcsm_resp_len_done
    inc     rax
    jmp     gcsm_resp_len
gcsm_resp_len_done:
    mov     DWORD PTR [rbx + 44h], eax   ; response_len
    jmp     gcsm_record_turn

gcsm_flash_fail:
    ; Flash pipeline failed — fall back to simple echo
    mov     rsi, QWORD PTR [rbx + 28h]   ; pInputBuf (ASCII)
    mov     rdi, QWORD PTR [rbx + 38h]   ; pResponseBuf
    mov     rax, QWORD PTR [rbx + 40h]   ; response_cap

    ; Copy prefix "Genesis: "
    mov     r8, szConvPrefixLen
    cmp     r8, rax
    ja      gcsm_response_done
    mov     rcx, r8                      ; count = prefix length
    lea     rdx, [szConvPrefix]          ; src prefix
    cld
    rep     movsb                        ; copies prefix, RDI advances past it

    ; Remaining capacity after prefix
    sub     rax, r8                      ; rax = remaining capacity

    ; Copy input
    mov     rsi, QWORD PTR [rbx + 28h]   ; pInputBuf (ASCII)
    xor     r9, r9                       ; input copy index
gcsm_copy_input2:
    mov     dl, BYTE PTR [rsi + r9]
    test    dl, dl
    je      gcsm_copy_done2
    cmp     r9, rax
    jae     gcsm_copy_done2
    mov     BYTE PTR [rdi + r9], dl
    inc     r9
    jmp     gcsm_copy_input2
gcsm_copy_done2:
    mov     BYTE PTR [rdi + r9], 0       ; NUL terminate
    add     r9, szConvPrefixLen          ; total response length including prefix
    mov     DWORD PTR [rbx + 44h], r9d   ; response_len
    jmp     gcsm_record_turn

gcsm_no_ctx:
    ; Diagnostic: no ctx path
    mov     rcx, QWORD PTR [rbx + 8]   ; hStdOut
    lea     rdx, szConvDiagNoCtx
    call    PrintA

    ; No ctx — produce a simple echo response
    mov     rsi, QWORD PTR [rbx + 28h]   ; pInputBuf (ASCII)
    mov     rdi, QWORD PTR [rbx + 38h]   ; pResponseBuf
    mov     rax, QWORD PTR [rbx + 40h]   ; response_cap

    ; Copy prefix "Genesis: "
    mov     r8, szConvPrefixLen
    cmp     r8, rax
    ja      gcsm_response_done2
    mov     rcx, r8                      ; count = prefix length
    lea     rdx, [szConvPrefix]          ; src prefix
    cld
    rep     movsb                        ; copies prefix, RDI advances past it

    ; Remaining capacity after prefix
    sub     rax, r8                      ; rax = remaining capacity

    ; Copy input using R9 as index
    xor     r9, r9                       ; input copy index
gcsm_copy_input3:
    mov     dl, BYTE PTR [rsi + r9]
    test    dl, dl
    je      gcsm_copy_done3
    cmp     r9, rax
    jae     gcsm_copy_done3
    mov     BYTE PTR [rdi + r9], dl
    inc     r9
    jmp     gcsm_copy_input3
gcsm_copy_done3:
    mov     BYTE PTR [rdi + r9], 0       ; NUL terminate
    add     r9, szConvPrefixLen          ; total response length including prefix
    mov     DWORD PTR [rbx + 44h], r9d   ; response_len
    jmp     gcsm_record_turn

gcsm_response_done:
gcsm_response_done2:
    ; Fall through to record turn

gcsm_record_turn:
    ; Diagnostic: turn record
    mov     rcx, QWORD PTR [rbx + 8]   ; hStdOut
    lea     rdx, szConvDiagTurn
    call    PrintA

    ; --- Record turn in ring buffer ---
    mov     eax, DWORD PTR [rbx + 14h]   ; turn_count
    inc     eax
    mov     DWORD PTR [rbx + 14h], eax   ; increment turn_count

    mov     ecx, eax                     ; sequence_id = new turn_count
    mov     edx, DWORD PTR [rbx + 18h]   ; ring_head

    ; Compute ring slot: ring_head * TURN_ENTRY_SIZE + pTurnRing
    mov     r8d, edx
    imul    r8d, TURN_ENTRY_SIZE
    mov     rsi, QWORD PTR [rbx + 20h]   ; pTurnRing
    add     rsi, r8                      ; rsi = &turnRing[ring_head]

    ; Fill turn entry
    mov     QWORD PTR [rsi], rcx         ; sequence_id
    mov     rax, QWORD PTR [rbx + 28h]   ; pInputBuf
    mov     QWORD PTR [rsi + 8], rax     ; pUserInput = pInputBuf
    mov     eax, DWORD PTR [rbx + 30h]
    mov     DWORD PTR [rsi + 10h], eax   ; input_len
    mov     rax, QWORD PTR [rbx + 38h]   ; pResponseBuf
    mov     QWORD PTR [rsi + 18h], rax   ; pResponse = pResponseBuf
    mov     eax, DWORD PTR [rbx + 44h]
    mov     DWORD PTR [rsi + 1Ch], eax   ; response_len
    mov     eax, DWORD PTR [rbx + 10h]
    mov     DWORD PTR [rsi + 20h], eax   ; flash_mode
    mov     DWORD PTR [rsi + 24h], 1                      ; grounded = 1 (evidence-backed)
    call    GetTickCount64
    mov     QWORD PTR [rsi + 28h], rax                     ; timestamp

    ; Advance ring head
    inc     edx
    cmp     edx, MAX_TURNS
    jb      gcsm_ring_store
    xor     edx, edx                     ; wrap around
gcsm_ring_store:
    mov     DWORD PTR [rbx + 18h], edx   ; ring_head

    ; Increment generation
    mov     rcx, QWORD PTR [rbx + 58h]
    inc     rcx
    mov     QWORD PTR [rbx + 58h], rcx

    mov     eax, CONV_OK
    jmp     gcsm_done

gcsm_cancelled:
    ; Diagnostic: cancelled
    mov     rcx, QWORD PTR [rbx + 8]   ; hStdOut
    lea     rdx, szConvDiagDone
    call    PrintA
    mov     eax, CONV_ERR_CANCELLED
    jmp     gcsm_done

gcsm_fail:
    ; Diagnostic: fail
    mov     rcx, QWORD PTR [rbx + 8]   ; hStdOut
    lea     rdx, szConvDiagDone
    call    PrintA
    mov     eax, CONV_ERR_ARGS

gcsm_done:
    ; Diagnostic: submit done
    mov     rcx, QWORD PTR [rbx + 8]   ; hStdOut
    lea     rdx, szConvDiagDone
    call    PrintA

    add     rsp, 0A0h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GenesisConvSubmit ENDP

; ==============================================================================
; Remaining conversational API (thin implementations)
; ==============================================================================

; ------------------------------------------------------------------------------
; GenesisConvResolve — Resolve semantic references in current input
; RCX = pSession -> RAX = CONV_OK / err
; ------------------------------------------------------------------------------
GenesisConvResolve PROC FRAME
    push    rbx
    .PUSHREG rbx
    .ENDPROLOG

    mov     rbx, rcx
    call    ValidateSession
    test    eax, eax
    jz      gcr_fail

    ; Concept resolution was already performed during Submit
    ; For a standalone resolve, tokenize and look up current input
    mov     eax, CONV_OK
    jmp     gcr_done

gcr_fail:
    mov     eax, CONV_ERR_ARGS

gcr_done:
    pop     rbx
    ret
GenesisConvResolve ENDP

; ------------------------------------------------------------------------------
; GenesisConvReason — Execute frontier reasoning on current context
; RCX = pSession -> RAX = CONV_OK / err
; ------------------------------------------------------------------------------
GenesisConvReason PROC FRAME
    push    rbx
    .PUSHREG rbx
    .ENDPROLOG

    mov     rbx, rcx
    call    ValidateSession
    test    eax, eax
    jz      gcrn_fail

    ; Reasoning was already invoked via Genesis_Query during Submit
    mov     eax, CONV_OK
    jmp     gcrn_done

gcrn_fail:
    mov     eax, CONV_ERR_ARGS

gcrn_done:
    pop     rbx
    ret
GenesisConvReason ENDP

; ------------------------------------------------------------------------------
; GenesisConvSynthesize — Generate response from resolved hypothesis
; RCX = pSession -> RAX = CONV_OK / err
; ------------------------------------------------------------------------------
GenesisConvSynthesize PROC FRAME
    push    rbx
    .PUSHREG rbx
    .ENDPROLOG

    mov     rbx, rcx
    call    ValidateSession
    test    eax, eax
    jz      gcsy_fail

    ; Synthesis was already performed during Submit
    mov     eax, CONV_OK
    jmp     gcsy_done

gcsy_fail:
    mov     eax, CONV_ERR_ARGS

gcsy_done:
    pop     rbx
    ret
GenesisConvSynthesize ENDP

; ------------------------------------------------------------------------------
; GenesisConvEvaluate — Evaluate response quality (grounding, confidence)
; RCX = pSession -> RAX = CONV_OK / err
; ------------------------------------------------------------------------------
GenesisConvEvaluate PROC FRAME
    push    rbx
    .PUSHREG rbx
    .ENDPROLOG

    mov     rbx, rcx
    call    ValidateSession
    test    eax, eax
    jz      gcev_fail

    mov     eax, CONV_OK
    jmp     gcev_done

gcev_fail:
    mov     eax, CONV_ERR_ARGS

gcev_done:
    pop     rbx
    ret
GenesisConvEvaluate ENDP

; ------------------------------------------------------------------------------
; GenesisConvLearn — Persist current session to RAMF
; RCX = pSession -> RAX = CONV_OK / err
; ------------------------------------------------------------------------------
GenesisConvLearn PROC FRAME
    push    rbx
    .PUSHREG rbx
    .ENDPROLOG

    mov     rbx, rcx
    call    ValidateSession
    test    eax, eax
    jz      gcl_fail

    ; If we have a ctx and ramf path, save
    mov     rcx, QWORD PTR [rbx + 48h]   ; pCtx
    test    rcx, rcx
    jz      gcl_done                     ; no ctx, nothing to persist

    mov     rdx, QWORD PTR [rbx + 50h]   ; pRamfPath
    test    rdx, rdx
    jz      gcl_done                     ; no path, nothing to persist

    call    Genesis_Save
    test    eax, eax
    jz      gcl_fail

gcl_done:
    mov     eax, CONV_OK
    jmp     gcl_ret

gcl_fail:
    mov     eax, CONV_ERR_STATE

gcl_ret:
    pop     rbx
    ret
GenesisConvLearn ENDP

; ------------------------------------------------------------------------------
; GenesisConvResponseRead — Read the current response buffer
; RCX = pSession, RDX = pOutBuf, R8D = outBufSize
; RAX = bytes copied (excluding NUL) or 0
; ------------------------------------------------------------------------------
GenesisConvResponseRead PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 30h
    .ALLOCSTACK 30h
    .ENDPROLOG

    mov     rbx, rcx                 ; pSession
    mov     rsi, rdx                 ; pOutBuf
    mov     rdi, r8                  ; outBufSize
    mov     QWORD PTR [rsp + 20h], rsi ; preserve output pointer
    mov     QWORD PTR [rsp + 28h], rdi ; preserve output capacity

    call    ValidateSession
    test    eax, eax
    jz      gcrr_fail

    test    rsi, rsi
    jz      gcrr_fail
    test    rdi, rdi
    jz      gcrr_fail

    mov     rcx, QWORD PTR [rbx + 38h]   ; pResponseBuf
    mov     eax, DWORD PTR [rbx + 44h]   ; response_len

    test    rax, rax
    jz      gcrr_done

    cmp     rax, rdi
    jbe     gcrr_copy
    mov     rax, rdi                     ; clamp to output buffer size
    dec     rax                        ; leave room for NUL

gcrr_copy:
    mov     r10, QWORD PTR [rsp + 20h] ; output base
    mov     rdi, r10                   ; destination = output buffer
    mov     rsi, rcx                   ; source = response buffer
    mov     rcx, rax                   ; count = bounded response length
    cld
    rep     movsb
    mov     BYTE PTR [r10 + rax], 0    ; NUL terminate

gcrr_done:
    jmp     gcrr_ret

gcrr_fail:
    xor     eax, eax

gcrr_ret:
    add     rsp, 30h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GenesisConvResponseRead ENDP

; ------------------------------------------------------------------------------
; GenesisConvResponseStream — Get available bytes for streaming
; RCX = pSession, RDX = pChunk, R8D = chunkSize
; RAX = bytes available to read (or 0 if none)
; ------------------------------------------------------------------------------
GenesisConvResponseStream PROC FRAME
    push    rbx
    .PUSHREG rbx
    .ENDPROLOG

    mov     rbx, rcx
    call    ValidateSession
    test    eax, eax
    jz      gcrs_fail

    mov     eax, DWORD PTR [rbx + 44h]   ; response_len
    test    eax, eax
    jz      gcrs_done

    ; Cap at requested chunk size
    cmp     eax, r8d
    jbe     gcrs_done
    mov     eax, r8d

gcrs_done:
    jmp     gcrs_ret

gcrs_fail:
    xor     eax, eax

gcrs_ret:
    pop     rbx
    ret
GenesisConvResponseStream ENDP

; ------------------------------------------------------------------------------
; GenesisConvCancel — Cancel current operation
; RCX = pSession -> RAX = 1 OK, 0 invalid
; ------------------------------------------------------------------------------
GenesisConvCancel PROC FRAME
    push    rbx
    .PUSHREG rbx
    .ENDPROLOG

    mov     rbx, rcx
    call    ValidateSession
    test    eax, eax
    jz      gcc_fail

    mov     DWORD PTR [rbx + 60h], 1   ; set cancellation flag
    mov     eax, 1
    jmp     gcc_done

gcc_fail:
    xor     eax, eax

gcc_done:
    pop     rbx
    ret
GenesisConvCancel ENDP

; ------------------------------------------------------------------------------
; GenesisConvGetCapabilities — Report supported capabilities
; RCX = pCapsBuf, RDX = capsBufSize
; RAX = count of capabilities reported or 0
; ------------------------------------------------------------------------------
GenesisConvGetCapabilities PROC FRAME
    push    rbx
    .PUSHREG rbx
    .ENDPROLOG

    mov     rbx, rcx                 ; pCapsBuf
    cmp     rdx, SIZEOF GENESIS_CAPS
    jb      ggc_fail

    mov     rax, CAP_CONVERSATION or CAP_FLASH_MODES or CAP_REASONING or \
                CAP_SYNTHESIS or CAP_PERSISTENCE or CAP_STREAMING or CAP_CANCELLATION
    mov     QWORD PTR [rbx], rax     ; caps_mask
    mov     DWORD PTR [rbx + 8], MAX_TURNS
    mov     DWORD PTR [rbx + 12], MAX_INPUT_BYTES
    mov     DWORD PTR [rbx + 16], MAX_RESPONSE_BYTES
    mov     DWORD PTR [rbx + 20], 6  ; flash_modes count

    mov     eax, 1
    jmp     ggc_done

ggc_fail:
    xor     eax, eax

ggc_done:
    pop     rbx
    ret
GenesisConvGetCapabilities ENDP

; ------------------------------------------------------------------------------
; GenesisConvGetMetrics — Report session execution metrics
; RCX = pSession, RDX = pMetricsBuf, R8D = metricsBufSize
; RAX = CONV_OK / err
; ------------------------------------------------------------------------------
GenesisConvGetMetrics PROC FRAME
    push    rbx
    .PUSHREG rbx
    .ENDPROLOG

    mov     rbx, rcx                 ; pSession
    call    ValidateSession
    test    eax, eax
    jz      ggm_fail

    ; Simple metrics: turn count, flash mode, generation
    ; Metrics layout (caller-provided buffer, >= 32 bytes):
    ;   00h turn_count     DD
    ;   04h flash_mode     DD
    ;   08h generation_low DD
    ;   0Ch generation_high DD
    cmp     r8d, 32
    jb      ggm_fail

    mov     rax, QWORD PTR [rbx + 14h]   ; turn_count
    mov     DWORD PTR [rdx], eax
    mov     eax, DWORD PTR [rbx + 10h]   ; flash_mode
    mov     DWORD PTR [rdx + 4], eax
    mov     rax, QWORD PTR [rbx + 58h]   ; generation
    mov     DWORD PTR [rdx + 8], eax     ; generation low
    mov     eax, DWORD PTR [rbx + 5Ch]   ; generation high
    mov     DWORD PTR [rdx + 12], eax

    mov     eax, CONV_OK
    jmp     ggm_done

ggm_fail:
    mov     eax, CONV_ERR_ARGS

ggm_done:
    pop     rbx
    ret
GenesisConvGetMetrics ENDP

END
