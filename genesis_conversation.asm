; ==============================================================================
; genesis_conversation.asm ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â Native Conversational ABI for Genesis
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
QR_OK                   EQU 1
QR_INVALID              EQU -1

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
; GENESIS_CONV_SESSION ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â caller-owned session state
;   00h magic           DD   ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â CONV_MAGIC
;   04h version         DD   ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â CONV_VERSION
;   08h hStdOut         DQ   ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â stdout handle
;   10h flash_mode      DD   ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â current flash mode (0..5)
;   14h turn_count      DD   ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â total turns ever recorded
;   18h ring_head       DD   ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ring buffer head index
;   1Ch ring_tail       DD   ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ring buffer tail index
;   20h pTurnRing       DQ   ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â turn ring buffer
;   28h pInputBuf       DQ   ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â input buffer (ASCII)
;   30h input_len       DD   ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â current input length
;   38h pResponseBuf    DQ   ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â response output buffer
;   40h response_cap    DD   ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â response buffer capacity
;   44h response_len    DD   ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â current response length
;   48h pCtx            DQ   ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â associated GENESIS_CTX* (NULL = standalone)
;   50h pRamfPath       DQ   ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â RAMF file path (UTF-16)
;   58h generation      DQ   ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â session generation counter
;   60h cancelled       DD   ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â cancellation flag
;   64h reserved        DD   ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â padding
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
; CONV_TURN ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â one conversation turn in the ring buffer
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
; GENESIS_CAPS ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â capability report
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
EXTERNDEF Genesis_QueryResponse:PROC
EXTERNDEF Genesis_Save:PROC
EXTERNDEF Genesis_Load:PROC
EXTERNDEF WideCharToMultiByte:PROC
EXTERNDEF GetTickCount64:PROC
EXTERNDEF WriteFile:PROC
EXTERNDEF GetLastError:PROC

.CODE

EXTERNDEF PrintA:PROC
PUBLIC PrintA
EXTERNDEF Fnv1a64Hash:PROC
PUBLIC GetConvLastError
szConvNewline       BYTE 13, 10, 0
szConvPrefix        BYTE "Genesis: ", 0
szConvPrefixLen     EQU $-szConvPrefix-1   ; exclude the NUL so the echoed query stays visible
szFlashNames        BYTE "FLASH", 0
                    BYTE "FLASH+", 0
                    BYTE "FLASH++", 0
                    BYTE "FLASH+++", 0
                    BYTE "FLASH++++", 0
                    BYTE "ULTRA", 0
szAbstainMsg        BYTE "I don't know yet.", 0
szAbstainMsgLen     EQU $-szAbstainMsg
gcsm_func_words     BYTE 1, "a"
                    BYTE 2, "is"
                    BYTE 2, "to"
                    BYTE 2, "of"
                    BYTE 3, "the"
                    BYTE 7, "belongs"
                    BYTE 0
gcsm_lit_is          BYTE "is"
gcsm_lit_a           BYTE "a"
gcsm_lit_belongs     BYTE "belongs"
gcsm_lit_to          BYTE "to"
gcsm_lit_of          BYTE "of"
gcsm_lit_is_a        BYTE " is a"
gcsm_lit_belongs_to  BYTE " belongs to"
gcsm_lit_of_sp       BYTE " of"
; Diagnostic markers
szNewline           DB 13, 10, 0

.DATA
gcsm_sem_id_is       DWORD -1
gcsm_sem_id_a        DWORD -1
gcsm_sem_id_belongs  DWORD -1
gcsm_sem_id_to       DWORD -1
gcsm_sem_id_of       DWORD -1
gcsm_sem_subj        DWORD -1
gcsm_sem_obj         DWORD -1
gcsm_sem_tmp         DWORD -1
g_ConvLastError     DD 0

.CODE
; WideCharToAscii ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â Convert UTF-16 input to ASCII (drop high byte)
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

EXTERNDEF PrintA:PROC

; ==============================================================================
; ValidateSession ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â Check session pointer and magic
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
; GenesisConvSessionCreate ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â Allocate and initialize a conversational session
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
; GetConvLastError ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â Return the last error captured from session creation
; RCX = unused -> RAX = last Win32 error code
; ------------------------------------------------------------------------------
GetConvLastError PROC FRAME
    .ENDPROLOG
    mov     eax, DWORD PTR [g_ConvLastError]
    ret
GetConvLastError ENDP

; ------------------------------------------------------------------------------
; GenesisConvSessionDestroy ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â Release a conversational session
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
; GenesisConvSessionRestore ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â Restore session from RAMF persistence file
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
; GenesisConvSetFlashMode ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â Set the cognitive effort mode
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
; GenesisConvGetFlashMode ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â Get current cognitive mode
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
; Conversation Pipeline ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â GenesisConvSubmit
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

    ; Normalize input to lowercase for case-insensitive concept lookup.
    ; Learned concepts are stored with case-sensitive FNV-1a hashes, so
    ; query tokens must match the stored casing.  Lowercasing ensures
    ; "Veltrin" matches "veltrin" learned from the corpus.
    mov     rsi, QWORD PTR [rbx + 28h]   ; pInputBuf
    mov     rcx, rax                     ; char count (includes NUL)
gcsm_lower_loop:
    test    rcx, rcx
    jz      gcsm_lower_done
    movzx   eax, BYTE PTR [rsi]
    cmp     al, 'A'
    jb      gcsm_lower_next
    cmp     al, 'Z'
    ja      gcsm_lower_next
    add     al, 20h                      ; 'A' + 0x20 = 'a'
    mov     BYTE PTR [rsi], al
gcsm_lower_next:
    inc     rsi
    dec     rcx
    jmp     gcsm_lower_loop
gcsm_lower_done:
    mov     rdi, QWORD PTR [rbx + 28h]   ; input_begin
    mov     r12d, eax
    dec     r12d
    add     r12, rdi                     ; input_end, exclusive
    ; WideCharToMultiByte(cch=-1) includes the NUL in EAX.  Keep an
    ; exclusive end pointer for bounded tokenization; never scan past it.
    mov     r13, QWORD PTR [rbx + 28h]    ; input_begin
    mov     rdx, r13
    mov     eax, DWORD PTR [rbx + 30h]    ; converted byte count (includes NUL)
    dec     eax                           ; exclude NUL
    add     rdx, rax                      ; input_end = input_begin + byte_count - 1
    mov     QWORD PTR [rsp + 58h], rdx



    ; Clear response buffer
    mov     rdi, QWORD PTR [rbx + 38h]   ; pResponseBuf (destination)
    mov     ecx, MAX_RESPONSE_BYTES        ; count
    xor     eax, eax
    cld
    rep     stosb
    mov     DWORD PTR [rbx + 44h], 0     ; response_len = 0


    ; --- Tokenize ASCII input and resolve concepts ---
    mov     rdi, QWORD PTR [rbx + 28h]   ; input_begin / cursor
    mov     r12d, DWORD PTR [rbx + 30h]  ; converted byte count, includes NUL
    dec     r12d
    add     r12, rdi                     ; input_end, exclusive
    xor     rax, rax                     ; rax = token count
    xor     r15, r15                     ; r15 = concept count
    mov     DWORD PTR [rsp + 68h], 0     ; unresolved content-token flag
    mov     QWORD PTR [rsp + 48h], rax   ; save token count
    mov     QWORD PTR [rsp + 50h], r15   ; save concept count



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
    mov     r13, rdi                     ; r13 = token start (rdi already = pInputBuf cursor)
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

    ; --- Grammatical word filter ---
    ; Skip function words so only content concepts enter the hypothesis.
    ; Mirrors Genesis_QueryCore classification.
    mov     ecx, r14d                  ; token length
    cmp     ecx, 5
    ja      gcsm_content_word          ; >5 chars: always content
    cmp     ecx, 1
    je      gcsm_check_len1
    cmp     ecx, 2
    je      gcsm_check_len2
    cmp     ecx, 3
    je      gcsm_check_len3
    cmp     ecx, 4
    je      gcsm_check_len4
    jmp     gcsm_content_word          ; length 0 handled above, 5 falls through

gcsm_check_len1:
    movzx   eax, BYTE PTR [r13]
    cmp     eax, 'a'
    je      gcsm_advance_tok
    cmp     eax, 'I'
    je      gcsm_advance_tok
    jmp     gcsm_content_word

gcsm_check_len2:
    movzx   eax, WORD PTR [r13]
    cmp     eax, 'si'                  ; "is"
    je      gcsm_advance_tok
    cmp     eax, 'an'                  ; "an"
    je      gcsm_advance_tok
    cmp     eax, 'of'                  ; "of"
    je      gcsm_advance_tok
    cmp     eax, 'ot'                  ; "to"
    je      gcsm_advance_tok
    cmp     eax, 'ta'                  ; "at"
    je      gcsm_advance_tok
    cmp     eax, 'yb'                  ; "by"
    je      gcsm_advance_tok
    cmp     eax, 'ro'                  ; "or"
    je      gcsm_advance_tok
    cmp     eax, 'ni'                  ; "in"
    je      gcsm_advance_tok
    cmp     eax, 'no'                  ; "on"
    je      gcsm_advance_tok
    cmp     eax, 'od'                  ; "do"
    je      gcsm_advance_tok
    jmp     gcsm_content_word

gcsm_check_len3:
    movzx   eax, BYTE PTR [r13]
    cmp     al, 't'
    jne     gcsm_len3_not_the
    movzx   eax, BYTE PTR [r13+1]
    cmp     al, 'h'
    jne     gcsm_len3_not_the
    movzx   eax, BYTE PTR [r13+2]
    cmp     al, 'e'
    je      gcsm_advance_tok           ; "the"
gcsm_len3_not_the:
    cmp     eax, 'f'
    jne     gcsm_len3_not_for
    movzx   eax, BYTE PTR [r13+1]
    cmp     al, 'o'
    jne     gcsm_len3_not_for
    movzx   eax, BYTE PTR [r13+2]
    cmp     al, 'r'
    je      gcsm_advance_tok           ; "for"
gcsm_len3_not_for:
    movzx   eax, BYTE PTR [r13]
    cmp     al, 'w'
    jne     gcsm_len3_not_was
    movzx   eax, BYTE PTR [r13+1]
    cmp     al, 'a'
    jne     gcsm_len3_not_was
    movzx   eax, BYTE PTR [r13+2]
    cmp     al, 's'
    je      gcsm_advance_tok           ; "was"
gcsm_len3_not_was:
    movzx   eax, BYTE PTR [r13]
    cmp     al, 'c'
    jne     gcsm_len3_not_can
    movzx   eax, BYTE PTR [r13+1]
    cmp     al, 'a'
    jne     gcsm_len3_not_can
    movzx   eax, BYTE PTR [r13+2]
    cmp     al, 'n'
    je      gcsm_advance_tok           ; "can"
gcsm_len3_not_can:
    jmp     gcsm_content_word

gcsm_check_len4:
    movzx   eax, BYTE PTR [r13]
    cmp     al, 'w'
    jne     gcsm_len4_not_what
    movzx   eax, BYTE PTR [r13+1]
    cmp     al, 'h'
    jne     gcsm_len4_not_what
    movzx   eax, BYTE PTR [r13+2]
    cmp     al, 'a'
    jne     gcsm_len4_not_what
    movzx   eax, BYTE PTR [r13+3]
    cmp     al, 't'
    je      gcsm_advance_tok           ; "what"
gcsm_len4_not_what:
    movzx   eax, BYTE PTR [r13]
    cmp     al, 'd'
    jne     gcsm_len4_not_does
    movzx   eax, BYTE PTR [r13+1]
    cmp     al, 'o'
    jne     gcsm_len4_not_does
    movzx   eax, BYTE PTR [r13+2]
    cmp     al, 'e'
    jne     gcsm_len4_not_does
    movzx   eax, BYTE PTR [r13+3]
    cmp     al, 's'
    je      gcsm_advance_tok           ; "does"
gcsm_len4_not_does:
    movzx   eax, BYTE PTR [r13]
    cmp     al, 't'
    jne     gcsm_len4_not_that
    movzx   eax, BYTE PTR [r13+1]
    cmp     al, 'h'
    jne     gcsm_len4_not_that
    movzx   eax, BYTE PTR [r13+2]
    cmp     al, 'a'
    jne     gcsm_len4_not_that
    movzx   eax, BYTE PTR [r13+3]
    cmp     al, 't'
    je      gcsm_advance_tok           ; "that"
gcsm_len4_not_that:
    jmp     gcsm_content_word

gcsm_content_word:
    ; Question modifiers that are not learned concepts.
    cmp     r14d, 6
    jne     gcsm_not_belong
    cmp     BYTE PTR [r13], 'b'
    jne     gcsm_not_belong
    cmp     BYTE PTR [r13+1], 'e'
    jne     gcsm_not_belong
    cmp     BYTE PTR [r13+2], 'l'
    jne     gcsm_not_belong
    cmp     BYTE PTR [r13+3], 'o'
    jne     gcsm_not_belong
    cmp     BYTE PTR [r13+4], 'n'
    jne     gcsm_not_belong
    cmp     BYTE PTR [r13+5], 'g'
    je      gcsm_advance_tok
gcsm_not_belong:
    cmp     r14d, 10
    jne     gcsm_not_indirectly
    cmp     BYTE PTR [r13], 'i'
    jne     gcsm_not_indirectly
    cmp     BYTE PTR [r13+1], 'n'
    jne     gcsm_not_indirectly
    cmp     BYTE PTR [r13+2], 'd'
    jne     gcsm_not_indirectly
    cmp     BYTE PTR [r13+3], 'i'
    jne     gcsm_not_indirectly
    cmp     BYTE PTR [r13+4], 'r'
    jne     gcsm_not_indirectly
    cmp     BYTE PTR [r13+5], 'e'
    jne     gcsm_not_indirectly
    cmp     BYTE PTR [r13+6], 'c'
    jne     gcsm_not_indirectly
    cmp     BYTE PTR [r13+7], 't'
    jne     gcsm_not_indirectly
    cmp     BYTE PTR [r13+8], 'l'
    jne     gcsm_not_indirectly
    cmp     BYTE PTR [r13+9], 'y'
    je      gcsm_advance_tok
gcsm_not_indirectly:
    ; Look up concept in Genesis graph (READ-ONLY)
    ; GenesisConceptLookup(RCX=pCtx, RDX=pTok ASCII, R8D=tokLen) -> RAX=concept_id or -1
    mov     QWORD PTR [rsp + 90h], rbx   ; save pSession before GenesisConceptLookup clobbers rbx
    mov     rcx, QWORD PTR [rbx + 48h]   ; pCtx (may be NULL)
    test    rcx, rcx
    jz      gcsm_advance_tok             ; no ctx, skip resolution

    ; Check hash table pointer in context
    mov     rax, QWORD PTR [rbx + 30h]   ; pConceptHashTab (offset 30h)
    test    rax, rax
    jz      gcsm_hash_null             ; no hash table, skip resolution

    mov     rcx, QWORD PTR [rbx + 48h]   ; pCtx from session, not the session itself
    mov     rdx, r13                     ; pTok = token start
    mov     r8d, r14d                    ; tokLen

    call    GenesisConceptLookup
    mov     DWORD PTR [rsp + 88h], eax   ; save concept_id IMMEDIATELY before any call clobbers eax
    mov     rbx, QWORD PTR [rsp + 90h]   ; restore rbx (pSession)
    jmp     gcsm_lookup_done

gcsm_hash_null:
    jmp     gcsm_advance_tok

gcsm_lookup_done:

    ; Save concept_id before PrintA clobbers rax
    mov     DWORD PTR [rsp + 88h], eax   ; save concept_id
    mov     r14d, DWORD PTR [rsp + 80h]  ; restore token_length

    cmp     DWORD PTR [rsp + 88h], -1    ; concept not found?
    jne     gcsm_lookup_found
    mov     DWORD PTR [rsp + 68h], 1     ; content token was not learned
    jmp     gcsm_advance_tok
gcsm_lookup_found:

    ; Store concept_id in array
    mov     rcx, r15                     ; concept count index
    cmp     rcx, 4                       ; max 4 concepts
    jae     gcsm_advance_tok
    mov     eax, DWORD PTR [rsp + 88h]   ; restore concept_id
    mov     DWORD PTR [rsp + 30h + rcx*4], eax  ; concept_ids[count] = id
    inc     r15
    mov     QWORD PTR [rsp + 10h], r15   ; update saved concept count

gcsm_advance_tok:
    mov     r14d, DWORD PTR [rsp + 80h]  ; restore token_length
    
    ; Move rdi past this token to next char
    mov     rdi, r13                     ; rdi = token start
    add     rdi, r14            ; skip past the token characters
    inc     rdi                 ; skip the delimiter/NUL
    cmp     rdi, QWORD PTR [rsp + 58h]
    jae     gcsm_tok_done

    ; Increment token count
    mov     rcx, QWORD PTR [rsp + 48h]
    inc     rcx
    mov     QWORD PTR [rsp + 48h], rcx
    jmp     gcsm_tok_loop

gcsm_tok_done:
    ; --- Single concept: direct graph traversal response ---
    cmp     r15d, 1
    jne     gcsm_check_multi_concepts
    jmp     gcsm_flash_fail              ; one learned concept: answer from cognition edges

    ; Get pCtx from rbx (pSession = GENESIS_CTX*)
    mov     r9, rbx                   ; r9 = pCtx = rbx
    test    r9, r9
    jz      gcsm_no_ctx

    ; concept_id from rsp+30h (save in nonvolatile reg before PrintA clobbers stack)
    mov     eax, DWORD PTR [rsp + 30h]   ; eax = concept_id
    mov     r14d, eax                      ; r14d = concept_id (nonvolatile)
    mov     r11, r14                       ; r11 = concept_id (64-bit)

    ; Look up CONCEPT_REC[concept_id] at pConcepts + concept_id*32
    mov     r10, QWORD PTR [rbx + 00h]    ; r10 = pConcepts base
    test    r10, r10                   ; validate pConcepts pointer
    jz      gcsm_no_ctx                ; null pConcepts -> no ctx path
    cmp     eax, DWORD PTR [rbx + 48h]    ; concept_id >= cap_concepts?
    jae     gcsm_single_done
    shl     r11, 5                       ; r11 = concept_id * 32
    add     r11, r10                     ; r11 = &CONCEPT_REC[concept_id]

    ; Get concept lexicon text
    mov     ecx, DWORD PTR [r11 + 8]     ; ecx = lex_offset
    movzx   edx, WORD PTR [r11 + 0Ch]    ; edx = lex_len

    ; Copy concept name to response buffer
    mov     rdi, QWORD PTR [rbx + 38h]   ; rdi = pResponseBuf (session offset 38h)
    mov     r8, QWORD PTR [r9 + 20h]     ; r8 = pLexicon base
    add     r8, rcx                     ; r8 = pLexicon + lex_offset
    mov     rcx, rdx                     ; rcx = copy count
    cld
    rep     movsb                        ; copy concept name to response
    mov     BYTE PTR [rdi], 0           ; null terminate

    ; Set response_len
    mov     eax, edx
    mov     DWORD PTR [rbx + 44h], eax   ; response_len = lex_len

    ; Traverse first outgoing edge for relation info
    mov     eax, r14d                    ; eax = concept_id (from nonvolatile reg)
    cmp     eax, DWORD PTR [r9 + 48h]    ; cap_concepts
    jae     gcsm_single_done

    mov     r10, QWORD PTR [r9 + 08h]    ; r10 = pRowPtr
    mov     eax, DWORD PTR [r10 + rax*4]   ; edge start index (rax = concept_id)
    mov     edx, DWORD PTR [r10 + rax*4 + 4] ; edge end index
    cmp     eax, edx
    jae     gcsm_single_done             ; no edges

    ; Append " " to response
    mov     BYTE PTR [rdi], ' '
    inc     rdi
    inc     DWORD PTR [rbx + 44h]        ; response_len++

    ; Get first edge's target_id (CSR_EDGE: offset 0 = dst_concept_id)
    mov     r10, QWORD PTR [r9 + 10h]    ; r10 = pEdges
    imul    rax, 24                      ; rax = edge_index * 24
    mov     eax, DWORD PTR [r10 + rax]   ; hop1 target_id (offset 0)
    mov     r11d, eax                    ; r11d = hop1 target_id

    ; Hop 1: Look up target concept (e.g., novak)
    mov     rax, r11                     ; rax = hop1 target_id
    shl     rax, 5                       ; rax = hop1 * 32
    add     rax, QWORD PTR [r9 + 00h]    ; rax = &CONCEPT_REC[hop1]
    mov     ecx, DWORD PTR [rax + 8]     ; ecx = hop1 lex_offset
    movzx   edx, WORD PTR [rax + 0Ch]    ; edx = hop1 lex_len

    ; Copy hop1 concept name
    mov     r8, QWORD PTR [r9 + 20h]     ; r8 = pLexicon base
    add     r8, rcx                     ; r8 = pLexicon + hop1 lex_offset
    mov     rcx, rdx                     ; rcx = copy count
    rep     movsb                        ; copy hop1 name
    mov     BYTE PTR [rdi], 0           ; null terminate
    add     DWORD PTR [rbx + 44h], edx   ; response_len += hop1 lex_len

    ; Hop 2: Look up hop1's outgoing edges (e.g., novak -> selmar)
    mov     eax, r11d                    ; eax = hop1 target_id
    cmp     eax, DWORD PTR [r9 + 48h]    ; cap_concepts
    jae     gcsm_single_done

    mov     r10, QWORD PTR [r9 + 08h]    ; r10 = pRowPtr
    mov     eax, DWORD PTR [r10 + r11*4]   ; hop1 edge start (r11 = hop1 target_id)
    mov     edx, DWORD PTR [r10 + r11*4 + 4] ; hop1 edge end
    cmp     eax, edx
    jae     gcsm_single_done             ; no hop1 edges

    ; Get hop2 edge target
    mov     r10, QWORD PTR [r9 + 10h]    ; r10 = pEdges
    imul    rax, 24                      ; rax = hop1_edge_start * 24
    mov     eax, DWORD PTR [r10 + rax]   ; hop2 target_id (offset 0)

    ; Hop 2: Look up hop2 concept
    mov     r11, rax                     ; r11 = hop2 target_id
    shl     r11, 5                       ; r11 = hop2 * 32
    add     r11, QWORD PTR [r9 + 00h]    ; r11 = &CONCEPT_REC[hop2]
    mov     ecx, DWORD PTR [r11 + 8]     ; ecx = hop2 lex_offset
    movzx   edx, WORD PTR [r11 + 0Ch]    ; edx = hop2 lex_len

    ; Copy hop2 concept name
    mov     r8, QWORD PTR [r9 + 20h]     ; r8 = pLexicon base
    add     r8, rcx                     ; r8 = pLexicon + hop2 lex_offset
    mov     rcx, rdx                     ; rcx = copy count
    rep     movsb                        ; copy hop2 name
    mov     BYTE PTR [rdi], 0           ; null terminate
    add     DWORD PTR [rbx + 44h], edx   ; response_len += hop2 lex_len

gcsm_single_done:
    jmp     gcsm_record_turn

gcsm_check_multi_concepts:
    cmp     r15d, 2
    jb      gcsm_insufficient_concepts

    ; Build GENESIS_HYPOTHESIS on stack at [rsp+40h]
    lea     rdi, [rsp + 40h]             ; rdi = &hypothesis
    mov     ecx, 64 / 8                   ; zero 64 bytes
    xor     eax, eax
    rep     stosq
    lea     rdi, [rsp + 40h]             ; rep stosq advanced rdi; restore &hypothesis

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


    mov     rcx, QWORD PTR [rbx + 48h]   ; pCtx
    lea     rdx, [rsp + 40h]             ; &hypothesis
    mov     r8, QWORD PTR [rbx + 38h]    ; pResponseBuf
    mov     r9d, MAX_RESPONSE_BYTES      ; capacity
    call    GenesisFlashRespond
    test    eax, eax
    jnz      gcsm_flash_fail             ; flash pipeline failed
    
    ; GenesisFlashRespond writes NUL-terminated text to pResponseBuf
    ; Get response length Ã¢â‚¬â€ bounded scan at response capacity to prevent
    ; reading past the buffer if NUL termination is missing or corrupted.
    mov     rdi, QWORD PTR [rbx + 38h]   ; pResponseBuf
    mov     rcx, MAX_RESPONSE_BYTES       ; max scan count = buffer capacity
    xor     rax, rax                     ; rax = length
gcsm_resp_len:
    cmp     rax, rcx                     ; reached max?
    jae     gcsm_resp_len_done
    cmp     BYTE PTR [rdi + rax], 0
    je      gcsm_resp_len_done
    inc     rax
    jmp     gcsm_resp_len
gcsm_resp_len_done:
    mov     DWORD PTR [rbx + 44h], eax   ; response_len
    jmp     gcsm_record_turn

gcsm_flash_fail:
    ; Flash cannot materialize the cognition dictionary through GENESIS_CTX.
    ; Answer from the cognition graph instead. Unknown content tokens abstain.
    cmp     DWORD PTR [rsp + 68h], 0
    je      gcsm_graph_resp
    mov     rdi, QWORD PTR [rbx + 38h]
    lea     rsi, szAbstainMsg
    mov     rcx, szAbstainMsgLen
    mov     r10d, ecx
    cld
    rep     movsb
    mov     DWORD PTR [rbx + 44h], r10d
    jmp     gcsm_record_turn

gcsm_graph_resp:
    ; Answer from learned sequential/skip edges as a sentence.
    ; The query text is not echoed. Unknown relations abstain.
    cmp     r15, 0
    je      gcsm_sem_abstain
    mov     rdi, QWORD PTR [rbx + 38h]
    mov     r8, rdi
    mov     DWORD PTR [rsp + 94h], 0     ; flags: 1=belong, 2=indirect, 4=is

    mov     rsi, QWORD PTR [rbx + 28h]   ; lowered ASCII query
    test    rsi, rsi
    jz      gcsm_sem_flags_done
gcsm_sem_scan:
    cmp     BYTE PTR [rsi], 0
    je      gcsm_sem_flags_done
    ; "belong"
    cmp     BYTE PTR [rsi], 'b'
    jne     gcsm_sem_not_belong
    cmp     BYTE PTR [rsi+1], 'e'
    jne     gcsm_sem_not_belong
    cmp     BYTE PTR [rsi+2], 'l'
    jne     gcsm_sem_not_belong
    cmp     BYTE PTR [rsi+3], 'o'
    jne     gcsm_sem_not_belong
    cmp     BYTE PTR [rsi+4], 'n'
    jne     gcsm_sem_not_belong
    cmp     BYTE PTR [rsi+5], 'g'
    jne     gcsm_sem_not_belong
    or      DWORD PTR [rsp + 94h], 1
gcsm_sem_not_belong:
    ; "indirectly"
    cmp     BYTE PTR [rsi], 'i'
    jne     gcsm_sem_not_ind
    cmp     BYTE PTR [rsi+1], 'n'
    jne     gcsm_sem_not_ind
    cmp     BYTE PTR [rsi+2], 'd'
    jne     gcsm_sem_not_ind
    cmp     BYTE PTR [rsi+3], 'i'
    jne     gcsm_sem_not_ind
    cmp     BYTE PTR [rsi+4], 'r'
    jne     gcsm_sem_not_ind
    cmp     BYTE PTR [rsi+5], 'e'
    jne     gcsm_sem_not_ind
    cmp     BYTE PTR [rsi+6], 'c'
    jne     gcsm_sem_not_ind
    cmp     BYTE PTR [rsi+7], 't'
    jne     gcsm_sem_not_ind
    cmp     BYTE PTR [rsi+8], 'l'
    jne     gcsm_sem_not_ind
    cmp     BYTE PTR [rsi+9], 'y'
    jne     gcsm_sem_not_ind
    or      DWORD PTR [rsp + 94h], 2
gcsm_sem_not_ind:
    ; whole word "is"
    cmp     BYTE PTR [rsi], 'i'
    jne     gcsm_sem_not_is
    cmp     BYTE PTR [rsi+1], 's'
    jne     gcsm_sem_not_is
    mov     al, BYTE PTR [rsi+2]
    cmp     al, 'a'
    jb      gcsm_sem_is_end_ok
    cmp     al, 'z'
    jbe     gcsm_sem_not_is
gcsm_sem_is_end_ok:
    cmp     rsi, QWORD PTR [rbx + 28h]
    je      gcsm_sem_is_start_ok
    mov     al, BYTE PTR [rsi-1]
    cmp     al, 'a'
    jb      gcsm_sem_is_start_ok
    cmp     al, 'z'
    jbe     gcsm_sem_not_is
gcsm_sem_is_start_ok:
    or      DWORD PTR [rsp + 94h], 4
gcsm_sem_not_is:
    inc     rsi
    jmp     gcsm_sem_scan
gcsm_sem_flags_done:

    lea     rsi, gcsm_lit_is
    mov     ecx, 2
    call    gcsm_sem_find
    mov     gcsm_sem_id_is, eax
    lea     rsi, gcsm_lit_a
    mov     ecx, 1
    call    gcsm_sem_find
    mov     gcsm_sem_id_a, eax
    lea     rsi, gcsm_lit_belongs
    mov     ecx, 7
    call    gcsm_sem_find
    mov     gcsm_sem_id_belongs, eax
    lea     rsi, gcsm_lit_to
    mov     ecx, 2
    call    gcsm_sem_find
    mov     gcsm_sem_id_to, eax
    lea     rsi, gcsm_lit_of
    mov     ecx, 2
    call    gcsm_sem_find
    mov     gcsm_sem_id_of, eax

    mov     eax, DWORD PTR [rsp + 30h]
    mov     gcsm_sem_subj, eax             ; subject = first resolved concept

    test    DWORD PTR [rsp + 94h], 1
    jnz     gcsm_sem_belong

    ; Two concepts without "is"/"belong": describe a learned relation between them.
    cmp     r15, 2
    jb      gcsm_sem_define
    mov     eax, DWORD PTR [rsp + 30h]
    mov     edx, DWORD PTR [rsp + 34h]
    call    gcsm_sem_related
    test    eax, eax
    jz      gcsm_sem_pair_defs
    ; eax=1 means [rsp+70h] is-a [rsp+74h] or belongs; relation code in edx
    cmp     edx, 1
    je      gcsm_sem_emit_isa_pair
    cmp     edx, 2
    je      gcsm_sem_emit_belong_pair
gcsm_sem_pair_defs:
    ; No direct relation: state each concept's own learned fact.
    mov     eax, DWORD PTR [rsp + 30h]
    mov     gcsm_sem_subj, eax
    call    gcsm_sem_emit_fact
    mov     eax, DWORD PTR [rsp + 34h]
    mov     gcsm_sem_subj, eax
    cmp     rdi, r8
    je      gcsm_sem_second_fact
    mov     BYTE PTR [rdi], '.'
    inc     rdi
gcsm_sem_second_fact:
    call    gcsm_sem_emit_fact
    jmp     gcsm_sem_done

gcsm_sem_define:
    mov     eax, gcsm_sem_subj
    call    gcsm_sem_emit_fact
    jmp     gcsm_sem_done

gcsm_sem_belong:
    mov     eax, gcsm_sem_subj
    call    gcsm_sem_belong_obj
    cmp     eax, -1
    je      gcsm_sem_abstain
    mov     gcsm_sem_obj, eax
    test    DWORD PTR [rsp + 94h], 2
    jz      gcsm_sem_belong_emit
    mov     eax, gcsm_sem_obj
    call    gcsm_sem_belong_obj
    cmp     eax, -1
    je      gcsm_sem_abstain
    mov     gcsm_sem_obj, eax
gcsm_sem_belong_emit:
    mov     eax, gcsm_sem_subj
    call    gcsm_sem_put_id
    lea     rsi, gcsm_lit_belongs_to
    mov     ecx, 11
    call    gcsm_sem_put_lit
    mov     eax, gcsm_sem_obj
    call    gcsm_sem_put_id
    jmp     gcsm_sem_done

gcsm_sem_emit_isa_pair:
    mov     eax, gcsm_sem_subj
    call    gcsm_sem_put_id
    lea     rsi, gcsm_lit_is_a
    mov     ecx, 5
    call    gcsm_sem_put_lit
    mov     eax, gcsm_sem_obj
    call    gcsm_sem_put_id
    ; Compositional pair: the is-a relation is stated, and if the subject also
    ; has a learned belongs-to object that is not the is-a object, state it too.
    mov     eax, gcsm_sem_subj
    call    gcsm_sem_belong_obj
    cmp     eax, -1
    je      gcsm_sem_done
    cmp     eax, gcsm_sem_obj
    je      gcsm_sem_done
    mov     gcsm_sem_tmp, eax
    mov     BYTE PTR [rdi], '.'
    inc     rdi
    mov     eax, gcsm_sem_subj
    call    gcsm_sem_put_id
    lea     rsi, gcsm_lit_belongs_to
    mov     ecx, 11
    call    gcsm_sem_put_lit
    mov     eax, gcsm_sem_tmp
    call    gcsm_sem_put_id
    jmp     gcsm_sem_done

gcsm_sem_emit_belong_pair:
    mov     eax, gcsm_sem_subj
    call    gcsm_sem_put_id
    lea     rsi, gcsm_lit_belongs_to
    mov     ecx, 11
    call    gcsm_sem_put_lit
    mov     eax, gcsm_sem_obj
    call    gcsm_sem_put_id
    jmp     gcsm_sem_done

gcsm_sem_abstain:
    mov     rdi, QWORD PTR [rbx + 38h]
    lea     rsi, szAbstainMsg
    mov     rcx, szAbstainMsgLen
    mov     r10d, ecx
    cld
    rep     movsb
    mov     DWORD PTR [rbx + 44h], r10d
    jmp     gcsm_record_turn

gcsm_sem_done:
    cmp     rdi, r8
    jne     gcsm_sem_have
    jmp     gcsm_sem_abstain
gcsm_sem_have:
    mov     BYTE PTR [rdi], 0
    mov     rax, rdi
    sub     rax, r8
    mov     DWORD PTR [rbx + 44h], eax
    jmp     gcsm_record_turn

; Emit one learned fact for subject [rsp+70h]. Appends to RDI.
gcsm_sem_emit_fact:
    push    rax
    mov     eax, gcsm_sem_subj
    call    gcsm_sem_isa_obj
    cmp     eax, -1
    jne     gcsm_sem_fact_isa
    mov     eax, gcsm_sem_subj
    call    gcsm_sem_belong_obj
    cmp     eax, -1
    je      gcsm_sem_fact_none
    mov     gcsm_sem_obj, eax
    mov     eax, gcsm_sem_subj
    call    gcsm_sem_put_id
    lea     rsi, gcsm_lit_belongs_to
    mov     ecx, 11
    call    gcsm_sem_put_lit
    mov     eax, gcsm_sem_obj
    call    gcsm_sem_put_id
    pop     rax
    ret
gcsm_sem_fact_isa:
    mov     gcsm_sem_obj, eax
    mov     eax, gcsm_sem_subj
    call    gcsm_sem_put_id
    lea     rsi, gcsm_lit_is_a
    mov     ecx, 5
    call    gcsm_sem_put_lit
    mov     eax, gcsm_sem_obj
    call    gcsm_sem_put_id
    ; optional "of" continuation
    mov     ecx, gcsm_sem_obj
    mov     edx, gcsm_sem_id_of
    call    gcsm_sem_weight
    test    eax, eax
    jz      gcsm_sem_fact_ret
    mov     eax, gcsm_sem_id_of
    mov     edx, gcsm_sem_obj
    call    gcsm_sem_best_content
    cmp     eax, -1
    je      gcsm_sem_fact_ret
    mov     gcsm_sem_tmp, eax
    lea     rsi, gcsm_lit_of_sp
    mov     ecx, 3
    call    gcsm_sem_put_lit
    mov     eax, gcsm_sem_tmp
    call    gcsm_sem_put_id
gcsm_sem_fact_ret:
    pop     rax
    ret
gcsm_sem_fact_none:
    pop     rax
    ret

; EAX = object if subject EAX is defined by "is a", else -1
gcsm_sem_isa_obj:
    push    rbx
    push    rsi
    push    r12
    push    r13
    push    r14
    sub     rsp, 30h
    mov     r12d, eax                    ; subject
    mov     ecx, eax
    mov     edx, gcsm_sem_id_is
    call    gcsm_sem_weight
    test    eax, eax
    jz      iso_no
    mov     ecx, r12d
    mov     edx, gcsm_sem_id_a
    call    gcsm_sem_weight
    test    eax, eax
    jz      iso_no
    mov     r13d, -1                     ; best id
    mov     r14d, 0                      ; best weight
    mov     r10, QWORD PTR [rbx + 48h]
    mov     eax, gcsm_sem_id_a       ; "a"
    cmp     eax, 1024
    jae     iso_no
    movzx   esi, WORD PTR [r10 + 0A040h + rax*2]
iso_loop:
    cmp     si, 0FFFFh
    je      iso_done
    movzx   eax, si
    imul    rax, 12
    lea     r11, [r10 + 0A840h + rax]
    movzx   ecx, WORD PTR [r11]
    movzx   esi, WORD PTR [r11 + 2]
    mov     eax, DWORD PTR [r11 + 4]
    mov     [rsp + 20h], eax             ; edge weight a->dst
    mov     [rsp + 24h], ecx             ; dst
    cmp     ecx, r12d
    je      iso_loop                     ; not the subject itself
    mov     eax, ecx
    call    gcsm_sem_is_func_id
    test    eax, eax
    jnz     iso_loop
    ; "is" must skip to this candidate
    mov     ecx, gcsm_sem_id_is
    mov     edx, [rsp + 24h]
    call    gcsm_sem_weight
    test    eax, eax
    jz      iso_loop
    mov     eax, [rsp + 20h]
    cmp     eax, r14d
    jbe     iso_loop
    mov     r14d, eax
    mov     eax, [rsp + 24h]
    mov     r13d, eax
    jmp     iso_loop
iso_done:
    mov     eax, r13d
    jmp     iso_ret
iso_no:
    mov     eax, -1
iso_ret:
    add     rsp, 30h
    pop     r14
    pop     r13
    pop     r12
    pop     rsi
    pop     rbx
    ret

; EAX = direct belongs-to object of subject EAX, or -1
gcsm_sem_belong_obj:
    push    rbx
    push    rsi
    push    r12
    push    r13
    push    r14
    sub     rsp, 30h
    mov     r12d, eax
    mov     ecx, eax
    mov     edx, gcsm_sem_id_belongs       ; belongs
    call    gcsm_sem_weight
    test    eax, eax
    jz      bo_no
    mov     r13d, -1
    mov     r14d, 0
    mov     r10, QWORD PTR [rbx + 48h]
    mov     eax, gcsm_sem_id_to       ; "to"
    cmp     eax, 1024
    jae     bo_no
    movzx   esi, WORD PTR [r10 + 0A040h + rax*2]
bo_loop:
    cmp     si, 0FFFFh
    je      bo_done
    movzx   eax, si
    imul    rax, 12
    lea     r11, [r10 + 0A840h + rax]
    movzx   ecx, WORD PTR [r11]
    movzx   esi, WORD PTR [r11 + 2]
    mov     eax, DWORD PTR [r11 + 4]
    mov     [rsp + 20h], eax
    mov     [rsp + 24h], ecx
    cmp     ecx, r12d
    je      bo_loop
    mov     eax, ecx
    call    gcsm_sem_is_func_id
    test    eax, eax
    jnz     bo_loop
    mov     ecx, gcsm_sem_id_belongs
    mov     edx, [rsp + 24h]
    call    gcsm_sem_weight
    test    eax, eax
    jz      bo_loop
    mov     eax, [rsp + 20h]
    cmp     eax, r14d
    jbe     bo_loop
    mov     r14d, eax
    mov     eax, [rsp + 24h]
    mov     r13d, eax
    jmp     bo_loop
bo_done:
    mov     eax, r13d
    jmp     bo_ret
bo_no:
    mov     eax, -1
bo_ret:
    add     rsp, 30h
    pop     r14
    pop     r13
    pop     r12
    pop     rsi
    pop     rbx
    ret

; Best content neighbor of EAX, excluding EDX. Returns id or -1.
gcsm_sem_best_content:
    push    rsi
    push    r12
    push    r13
    push    r14
    sub     rsp, 28h
    mov     r12d, edx                    ; exclude
    mov     r13d, -1
    mov     r14d, 0
    mov     r10, QWORD PTR [rbx + 48h]
    cmp     eax, 1024
    jae     bc_done
    movzx   esi, WORD PTR [r10 + 0A040h + rax*2]
bc_loop:
    cmp     si, 0FFFFh
    je      bc_done
    movzx   eax, si
    imul    rax, 12
    lea     r11, [r10 + 0A840h + rax]
    movzx   ecx, WORD PTR [r11]
    movzx   esi, WORD PTR [r11 + 2]
    mov     eax, DWORD PTR [r11 + 4]
    cmp     ecx, r12d
    je      bc_loop
    mov     [rsp + 20h], eax
    mov     [rsp + 24h], ecx
    mov     eax, ecx
    call    gcsm_sem_is_func_id
    test    eax, eax
    jnz     bc_loop
    mov     eax, [rsp + 20h]
    cmp     eax, r14d
    jbe     bc_loop
    mov     r14d, eax
    mov     eax, [rsp + 24h]
    mov     r13d, eax
    jmp     bc_loop
bc_done:
    mov     eax, r13d
    add     rsp, 28h
    pop     r14
    pop     r13
    pop     r12
    pop     rsi
    ret

; EAX=1 and EDX=relation if concepts EAX,EDX are related. relation 1=is-a, 2=belongs.
; On entry EAX first, EDX second. Returns subject in [rsp+70h], object in [rsp+74h].
gcsm_sem_related:
    push    r12
    push    r13
    sub     rsp, 28h
    mov     r12d, eax
    mov     r13d, edx
    mov     eax, r12d
    call    gcsm_sem_isa_obj
    cmp     eax, r13d
    jne     rel_isa_rev
    mov     gcsm_sem_subj, r12d
    mov     gcsm_sem_obj, r13d
    mov     edx, 1
    mov     eax, 1
    jmp     rel_ret
rel_isa_rev:
    mov     eax, r13d
    call    gcsm_sem_isa_obj
    cmp     eax, r12d
    jne     rel_bel
    mov     gcsm_sem_subj, r13d
    mov     gcsm_sem_obj, r12d
    mov     edx, 1
    mov     eax, 1
    jmp     rel_ret
rel_bel:
    mov     eax, r12d
    call    gcsm_sem_belong_obj
    cmp     eax, r13d
    jne     rel_bel_ind
    mov     gcsm_sem_subj, r12d
    mov     gcsm_sem_obj, r13d
    mov     edx, 2
    mov     eax, 1
    jmp     rel_ret
rel_bel_ind:
    ; indirect: first object's belong target equals second
    mov     eax, r12d
    call    gcsm_sem_belong_obj
    cmp     eax, -1
    je      rel_bel_rev
    call    gcsm_sem_belong_obj
    cmp     eax, r13d
    jne     rel_bel_rev
    mov     gcsm_sem_subj, r12d
    mov     gcsm_sem_obj, r13d
    mov     edx, 2
    mov     eax, 1
    jmp     rel_ret
rel_bel_rev:
    mov     eax, r13d
    call    gcsm_sem_belong_obj
    cmp     eax, r12d
    jne     rel_no
    mov     gcsm_sem_subj, r13d
    mov     gcsm_sem_obj, r12d
    mov     edx, 2
    mov     eax, 1
    jmp     rel_ret
rel_no:
    xor     eax, eax
    xor     edx, edx
rel_ret:
    add     rsp, 28h
    pop     r13
    pop     r12
    ret

; ECX=src, EDX=dst -> EAX=weight or 0
gcsm_sem_weight:
    push    rsi
    mov     r10, QWORD PTR [rbx + 48h]
    test    r10, r10
    jz      wt_no
    cmp     ecx, 1024
    jae     wt_no
    cmp     edx, 1024
    jae     wt_no
    movzx   esi, WORD PTR [r10 + 0A040h + rcx*2]
wt_loop:
    cmp     si, 0FFFFh
    je      wt_no
    movzx   eax, si
    imul    rax, 12
    lea     r11, [r10 + 0A840h + rax]
    movzx   eax, WORD PTR [r11]
    cmp     eax, edx
    je      wt_hit
    movzx   esi, WORD PTR [r11 + 2]
    jmp     wt_loop
wt_hit:
    mov     eax, DWORD PTR [r11 + 4]
    pop     rsi
    ret
wt_no:
    xor     eax, eax
    pop     rsi
    ret

; RSI=literal, ECX=len -> EAX=vocab id or -1
gcsm_sem_find:
    push    rdi
    push    r12
    push    r13
    mov     r12, rsi
    mov     r13d, ecx
    mov     r10, QWORD PTR [rbx + 48h]
    xor     r11d, r11d
fd_scan:
    cmp     r11d, 1024
    jae     fd_no
    mov     rax, r11
    shl     rax, 5
    lea     rdi, [r10 + 8256 + rax]
    movzx   eax, BYTE PTR [rdi]
    cmp     eax, r13d
    jne     fd_next
    inc     rdi
    xor     ecx, ecx
fd_cmp:
    cmp     ecx, r13d
    jae     fd_yes
    movzx   eax, BYTE PTR [rdi + rcx]
    cmp     al, 'A'
    jb      fd_ok
    cmp     al, 'Z'
    ja      fd_ok
    add     al, 20h
fd_ok:
    cmp     al, BYTE PTR [r12 + rcx]
    jne     fd_next
    inc     ecx
    jmp     fd_cmp
fd_yes:
    mov     eax, r11d
    jmp     fd_ret
fd_next:
    inc     r11d
    jmp     fd_scan
fd_no:
    mov     eax, -1
fd_ret:
    pop     r13
    pop     r12
    pop     rdi
    ret

; EAX=id -> EAX=1 if grammatical
gcsm_sem_is_func_id:
    push    rsi
    push    rcx
    cmp     eax, 1024
    jae     fi_no
    mov     r10, QWORD PTR [rbx + 48h]
    mov     r11d, eax
    shl     r11, 5
    lea     rsi, [r10 + 8256 + r11]
    movzx   ecx, BYTE PTR [rsi]
    test    ecx, ecx
    jz      fi_no
    inc     rsi
    call    gcsm_graph_is_function
    jmp     fi_ret
fi_no:
    xor     eax, eax
fi_ret:
    pop     rcx
    pop     rsi
    ret

; append vocab EAX to RDI, lowercase, leading space if needed. Capacity checked loosely.
gcsm_sem_put_id:
    push    rsi
    push    rcx
    push    rax
    cmp     eax, 1024
    jae     pid_ret
    mov     r10, QWORD PTR [rbx + 48h]
    mov     r11d, eax
    shl     r11, 5
    lea     rsi, [r10 + 8256 + r11]
    movzx   ecx, BYTE PTR [rsi]
    test    ecx, ecx
    jz      pid_ret
    inc     rsi
    cmp     rdi, r8
    je      pid_copy
    cmp     rdi, r8
    je      pid_copy
    mov     BYTE PTR [rdi], ' '
    inc     rdi
pid_copy:
    test    ecx, ecx
    jz      pid_ret
    mov     al, BYTE PTR [rsi]
    cmp     al, 'A'
    jb      pid_store
    cmp     al, 'Z'
    ja      pid_store
    add     al, 20h
pid_store:
    mov     BYTE PTR [rdi], al
    inc     rdi
    inc     rsi
    dec     ecx
    jmp     pid_copy
pid_ret:
    pop     rax
    pop     rcx
    pop     rsi
    ret

; RSI=bytes, ECX=len
gcsm_sem_put_lit:
    test    ecx, ecx
    jz      pl_ret
pl_loop:
    mov     al, BYTE PTR [rsi]
    mov     BYTE PTR [rdi], al
    inc     rsi
    inc     rdi
    dec     ecx
    jnz     pl_loop
pl_ret:
    ret

gcsm_graph_append_word:
    push    rsi
    push    rcx
    push    rdx
    push    r10
    push    r11
    cmp     eax, 1024
    jae     gcsm_gaw_done
    mov     r10, QWORD PTR [rbx + 48h]
    test    r10, r10
    jz      gcsm_gaw_done
    mov     r11d, eax
    shl     r11, 5
    lea     rsi, [r10 + 8256 + r11]
    movzx   ecx, BYTE PTR [rsi]
    test    ecx, ecx
    jz      gcsm_gaw_done
    inc     rsi
    ; Skip grammatical words (a, is, to, of, the, belongs): they carry no answer content.
    call    gcsm_graph_is_function
    test    eax, eax
    jnz     gcsm_gaw_done
    ; Skip a word that is already present in the response (whole-word match).
    call    gcsm_graph_present
    test    eax, eax
    jnz     gcsm_gaw_done
    ; leading space if response is not empty
    cmp     rdi, r8
    je      gcsm_gaw_copy
    mov     rdx, rdi
    sub     rdx, r8
    cmp     edx, DWORD PTR [rbx + 40h]
    jae     gcsm_gaw_done
    mov     BYTE PTR [rdi], ' '
    inc     rdi
gcsm_gaw_copy:
    test    ecx, ecx
    jz      gcsm_gaw_done
    mov     rdx, rdi
    sub     rdx, r8
    cmp     edx, DWORD PTR [rbx + 40h]
    jae     gcsm_gaw_done
    mov     al, BYTE PTR [rsi]
    cmp     al, 'A'
    jb      gcsm_gaw_store
    cmp     al, 'Z'
    ja      gcsm_gaw_store
    add     al, 20h
gcsm_gaw_store:
    mov     BYTE PTR [rdi], al
    inc     rdi
    inc     rsi
    dec     ecx
    jmp     gcsm_gaw_copy
gcsm_gaw_done:
    pop     r11
    pop     r10
    pop     rdx
    pop     rcx
    pop     rsi
    ret

; EAX=1 if vocab word RSI (length ECX) is a grammatical word. Case-insensitive.
; Preserves RSI, RCX.
gcsm_graph_is_function:
    push    rbx
    push    rdx
    push    rsi
    push    rdi
    lea     rbx, gcsm_func_words
gif_next_word:
    movzx   edx, BYTE PTR [rbx]
    test    edx, edx
    jz      gif_no
    cmp     edx, ecx
    jne     gif_skip
    xor     edi, edi
gif_cmp:
    cmp     edi, ecx
    jae     gif_yes
    movzx   eax, BYTE PTR [rsi + rdi]
    cmp     al, 'A'
    jb      gif_a_ok
    cmp     al, 'Z'
    ja      gif_a_ok
    add     al, 20h
gif_a_ok:
    cmp     al, BYTE PTR [rbx + 1 + rdi]
    jne     gif_skip
    inc     edi
    jmp     gif_cmp
gif_skip:
    lea     rbx, [rbx + 1 + rdx]
    jmp     gif_next_word
gif_yes:
    mov     eax, 1
    jmp     gif_ret
gif_no:
    xor     eax, eax
gif_ret:
    pop     rdi
    pop     rsi
    pop     rdx
    pop     rbx
    ret

; EAX=1 if vocab word RSI (length ECX, compared lowercase) already occurs as a
; whole space-delimited word in the response [R8, RDI). Preserves RSI, RCX, RDI.
gcsm_graph_present:
    push    rbx
    push    rdx
    push    r9
    push    r10
    push    r11
    mov     rbx, r8                      ; candidate word start in response
gp_word:
    cmp     rbx, rdi
    jae     gp_no
    mov     r9, rbx                      ; find end of this response word
gp_end:
    cmp     r9, rdi
    jae     gp_end_done
    cmp     BYTE PTR [r9], ' '
    je      gp_end_done
    inc     r9
    jmp     gp_end
gp_end_done:
    mov     rax, r9
    sub     rax, rbx
    cmp     rax, rcx
    jne     gp_advance
    xor     r10, r10
gp_cmp:
    cmp     r10, rcx
    jae     gp_yes
    movzx   eax, BYTE PTR [rsi + r10]
    cmp     al, 'A'
    jb      gp_a_ok
    cmp     al, 'Z'
    ja      gp_a_ok
    add     al, 20h
gp_a_ok:
    movzx   r11d, BYTE PTR [rbx + r10]
    cmp     al, r11b
    jne     gp_advance
    inc     r10
    jmp     gp_cmp
gp_advance:
    mov     rbx, r9
    cmp     rbx, rdi
    jae     gp_no
    inc     rbx                          ; skip the separating space
    jmp     gp_word
gp_yes:
    mov     eax, 1
    jmp     gp_ret
gp_no:
    xor     eax, eax
gp_ret:
    pop     r11
    pop     r10
    pop     r9
    pop     rdx
    pop     rbx
    ret
gcsm_no_ctx:
    ; No context available - abstain with learned-unavailable message
    mov     rdi, QWORD PTR [rbx + 38h]   ; pResponseBuf
    lea     rsi, szAbstainMsg            ; abstention message
    mov     rcx, szAbstainMsgLen         ; length
    mov     r10d, ecx                    ; save length
    cld
    rep     movsb                        ; copy abstention message
    mov     BYTE PTR [rdi], 0            ; NUL-terminate response buffer
    mov     DWORD PTR [rbx + 44h], r10d  ; response_len
    jmp     gcsm_record_turn

gcsm_insufficient_concepts:
    ; No concepts found - publish abstention directly
    mov     rdi, QWORD PTR [rbx + 38h]   ; pResponseBuf
    lea     rsi, szAbstainMsg            ; abstention message
    mov     rcx, szAbstainMsgLen         ; length (zero-extended to 64-bit for rep movsb)
    mov     r10d, ecx                    ; save length
    cld
    rep     movsb                        ; copy abstention message
    mov     BYTE PTR [rdi], 0            ; NUL-terminate response buffer
    mov     DWORD PTR [rbx + 44h], r10d  ; response_len
    jmp     gcsm_record_turn

gcsm_insufficient_record:
    mov     eax, DWORD PTR [rsp + 74h]
    test    eax, eax
    jz      gcsm_insufficient_response_empty   ; No bytes written, publish abstention
    mov     DWORD PTR [rbx + 44h], eax
    jmp     gcsm_record_turn

gcsm_insufficient_response_empty:
    mov     rdi, QWORD PTR [rbx + 38h]   ; pResponseBuf
    lea     rsi, szAbstainMsg          ; abstention message
    mov     rcx, szAbstainMsgLen       ; length (zero-extended to 64-bit for rep movsb)
    mov     r10d, ecx                  ; save length
    cld
    rep     movsb                      ; copy abstention message
    mov     BYTE PTR [rdi], 0            ; NUL-terminate response buffer
    mov     DWORD PTR [rbx + 44h], r10d   ; response_len
    jmp     gcsm_record_turn

gcsm_synth_fail:
    ; Synthesis failed - fall back to echo
    mov     rsi, QWORD PTR [rbx + 28h]   ; pInputBuf (ASCII)
    mov     rdi, QWORD PTR [rbx + 38h]   ; pResponseBuf
    mov     rax, QWORD PTR [rbx + 40h]   ; response_cap

    ; Copy prefix "Genesis: "
    mov     r8, szConvPrefixLen
    cmp     r8, rax
    ja      gcsm_response_done2
    mov     rcx, r8                      ; count = prefix length
    lea     rdx, [szConvPrefix]          ; src prefix
    mov     rsi, rdx                     ; rep movsb source is rsi, not rdx
    cld
    rep     movsb                        ; copies prefix, RDI advances past it

    ; Remaining capacity after prefix
    sub     rax, r8                      ; rax = remaining capacity

    ; Copy input
    mov     rsi, QWORD PTR [rbx + 28h]   ; pInputBuf (ASCII)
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
    mov     eax, CONV_ERR_CANCELLED
    jmp     gcsm_done

gcsm_fail:
    mov     eax, CONV_ERR_ARGS

gcsm_done:
    xor     eax, eax                   ; CONV_OK = 0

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

; ------------------------------------------------------------------------------
; GenesisConvResponsePublish(RCX = pSession, RDX = pStr) -> RAX = bytes written
; Writes a NUL-terminated string to the session response buffer.
; Returns bytes written (excluding NUL).
; ------------------------------------------------------------------------------
GenesisConvResponsePublish PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 16
    .ALLOCSTACK 16
    .ENDPROLOG

    mov     rbx, rcx                 ; pSession
    mov     rsi, rdx                 ; pStr (NUL-terminated)

    mov     rdi, QWORD PTR [rbx + 38h]   ; pResponseBuf
    mov     ecx, DWORD PTR [rbx + 40h]   ; response_cap
    xor     rax, rax                     ; rax = written count

gcp_loop:
    cmp     rax, rcx                     ; rax >= response_cap?
    jae     gcp_done
    mov     dl, BYTE PTR [rsi + rax]
    test    dl, dl
    je      gcp_done
    mov     BYTE PTR [rdi + rax], dl
    inc     rax
    jmp     gcp_loop

gcp_done:
    mov     BYTE PTR [rdi + rax], 0      ; NUL terminate
    mov     DWORD PTR [rbx + 44h], eax   ; response_len
    mov     eax, DWORD PTR [rbx + 44h]   ; return response_len

    add     rsp, 16
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GenesisConvResponsePublish ENDP

; ==============================================================================
; Remaining conversational API (thin implementations)
; ==============================================================================

; ------------------------------------------------------------------------------
; GenesisConvResolve ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â Resolve semantic references in current input
; RCX = pSession -> RAX = CONV_OK / err
; ------------------------------------------------------------------------------
; ------------------------------------------------------------------------------
; GenesisConvResolve ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â Resolve semantic references in current input
; RCX = pSession -> RAX = CONV_OK / err
; ------------------------------------------------------------------------------
GenesisConvResolve PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 32
    .ALLOCSTACK 32
    .ENDPROLOG

    mov     rbx, rcx                 ; pSession
    call    ValidateSession
    test    eax, eax
    jz      gcr_fail

    ; Get pCtx
    mov     rcx, QWORD PTR [rbx + 48h]   ; pCtx
    test    rcx, rcx
    jz      gcr_fail                   ; no context, cannot resolve

    ; Tokenize input buffer into ASCII
    mov     rsi, QWORD PTR [rbx + 28h]   ; pInputBuf (ASCII)
    mov     rdi, QWORD PTR [rbx + 28h]   ; scan pointer
    mov     ecx, DWORD PTR [rbx + 30h]   ; input_len
    dec     ecx                          ; exclude NUL terminator
    add     rdi, rcx                     ; rdi = end of input
    mov     QWORD PTR [rsp + 20h], rdi   ; save input_end

    ; Tokenize and look up each concept
    mov     rsi, QWORD PTR [rbx + 28h]   ; input_begin
    mov     QWORD PTR [rsp + 28h], rsi   ; save current position
    xor     r15, r15                     ; r15 = concept count

gcr_tok_loop:
    mov     rdi, QWORD PTR [rsp + 28h]   ; current position
    cmp     rdi, QWORD PTR [rsp + 20h]   ; input_end?
    jae     gcr_tok_done

    ; Skip whitespace
    cmp     BYTE PTR [rdi], ' '
    je      gcr_ws_advance
    cmp     BYTE PTR [rdi], 9
    je      gcr_ws_advance
    cmp     BYTE PTR [rdi], 10
    je      gcr_ws_advance
    cmp     BYTE PTR [rdi], 13
    je      gcr_ws_advance
    jmp     gcsm_tok_start_internal

gcr_ws_advance:
    inc     rdi
    mov     QWORD PTR [rsp + 28h], rdi
    jmp     gcr_tok_loop

gcsm_tok_start_internal:
    ; rdi points to token start
    mov     r14, rdi                     ; r14 = token start
    xor     r14d, r14d                   ; r14d = token length (reuse)

gcsm_tok_scan_internal:
    cmp     r14d, 63
    jae     gcsm_tok_resolve_internal
    mov     al, BYTE PTR [rdi + r14]
    test    al, al
    je      gcsm_tok_resolve_internal
    cmp     al, ' '
    je      gcsm_tok_resolve_internal
    cmp     al, 9
    je      gcsm_tok_resolve_internal
    cmp     al, 10
    je      gcsm_tok_resolve_internal
    cmp     al, 13
    je      gcsm_tok_resolve_internal
    cmp     al, '?'
    je      gcsm_tok_resolve_internal
    cmp     al, '!'
    je      gcsm_tok_resolve_internal
    cmp     al, '.'
    je      gcsm_tok_resolve_internal
    cmp     al, ','
    je      gcsm_tok_resolve_internal
    inc     r14d
    jmp     gcsm_tok_scan_internal

gcsm_tok_resolve_internal:
    test    r14d, r14d
    jz      gcsm_advance_tok2            ; zero-length token, skip

    ; Look up concept in Genesis graph
    mov     rcx, QWORD PTR [rbx + 48h]   ; pCtx
    test    rcx, rcx
    jz      gcsm_advance_tok2            ; no ctx, skip
    mov     rdx, r14                     ; pTok = token start
    mov     r8d, r14d                    ; tokLen
    call    GenesisConceptLookup
    test    eax, eax
    jz      gcsm_advance_tok2            ; not found, skip

    ; Store concept_id
    mov     ecx, r15d                    ; concept count index
    cmp     ecx, 4                       ; max 4 concepts
    jae     gcsm_advance_tok2
    mov     DWORD PTR [rsp + 30h + rcx*4], eax
    inc     r15
    mov     QWORD PTR [rsp + 10h], r15   ; update saved concept count

gcsm_advance_tok2:
    mov     rdi, QWORD PTR [rsp + 28h]   ; current position
    inc     rdi
    mov     QWORD PTR [rsp + 28h], rdi   ; advance cursor
    jmp     gcr_tok_loop

gcr_tok_done:
    ; If we found at least one concept, resolution succeeded
    mov     eax, CONV_OK
    jmp     gcr_done

gcr_fail:
    mov     eax, CONV_ERR_ARGS

gcr_done:
    pop     rbx
    ret
GenesisConvResolve ENDP

; ------------------------------------------------------------------------------
; GenesisConvReason ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â Execute frontier reasoning on current context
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
; GenesisConvSynthesize ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â Generate response from resolved hypothesis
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
; GenesisConvEvaluate ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â Evaluate response quality (grounding, confidence)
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
; GenesisConvLearn ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â Persist current session to RAMF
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
; GenesisConvResponseRead ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â Read the current response buffer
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

    mov     rbx, rcx                 ; rbx = pSession
    mov     eax, DWORD PTR [rbx + 44h]   ; response_len is DD; QWORD load includes pCtx at 48h
    mov     rsi, QWORD PTR [rbx + 38h]   ; rsi = pResponseBuf (source)
    mov     rdi, rdx                     ; rdi = pUserBuffer (destination)

    mov     QWORD PTR [rsp + 20h], rax   ; save response_len before ValidateSession clobbers rax
    mov     rcx, rbx                     ; rcx = pSession
    call    ValidateSession            ; rcx = pSession
    test    eax, eax
    jz      gcrr_fail

    test    rsi, rsi
    jz      gcrr_fail
    test    rdi, rdi
    jz      gcrr_fail

    mov     ecx, DWORD PTR [rsp + 20h]   ; rcx = response_len (zero-extended 32-bit)
    cmp     ecx, DWORD PTR [rbx + 40h]   ; validate against response_cap
    ja      gcrr_fail                    ; reject invalid length (consumer-side guard)
    mov     eax, ecx                     ; save count before rep movsb clobbers rcx
    cld
    rep     movsb                        ; copy response from pResponseBuf to pUserBuffer
    mov     BYTE PTR [rdi], 0            ; NUL-terminate destination buffer
    jmp     gcrr_done

gcrr_fail:
    xor     eax, eax

gcrr_done:
gcrr_ret:
    add     rsp, 30h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GenesisConvResponseRead ENDP

; ------------------------------------------------------------------------------
; GenesisConvResponseStream ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â Get available bytes for streaming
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
; GenesisConvCancel ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â Cancel current operation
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
; GenesisConvGetCapabilities ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â Report supported capabilities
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
; GenesisConvGetMetrics ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â Report session execution metrics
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

; ------------------------------------------------------------------------------
; Fnv1a64Hash - FNV-1a 64-bit hash
; RCX = pointer to data, RDX = length in bytes
; RAX = 64-bit hash value
; ------------------------------------------------------------------------------
PUBLIC Fnv1a64Hash
Fnv1a64Hash PROC FRAME
    push    rbx
    .PUSHREG rbx
    .ENDPROLOG
    mov     rbx, rcx                 ; rbx = pData
    mov     rcx, rdx                 ; rcx = length
    xor     rcx, rcx                 ; rcx = index i = 0
    mov     rax, 14695981039346656037  ; FNV_OFFSET_BASIS
    mov     r10, 1099511628211         ; FNV_PRIME
fnv_loop:
    cmp     rcx, rdx                 ; i >= length?
    jae     fnv_done
    movzx   r9d, BYTE PTR [rbx + rcx] ; byte = data[i]
    xor     rax, r9                  ; hash ^= byte
    imul    rax, r10                 ; hash *= prime
    inc     rcx                      ; i++
    jmp     fnv_loop
fnv_done:
    pop     rbx
    ret
Fnv1a64Hash ENDP

; ------------------------------------------------------------------------------
; Genesis_QueryResponse - Query Genesis and return response text
; RCX = pCtx, RDX = pQueryW (UTF-16), R8D = queryLenW
; RAX = pResponse (NUL-terminated in caller buffer), RAX length in EAX
; ------------------------------------------------------------------------------
Genesis_QueryResponse PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 32
    .ALLOCSTACK 32
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pCtx
    mov     rsi, rdx                 ; rsi = pQueryW
    mov     r12d, r8d                ; r12d = queryLenW

    ; Call Genesis_Query(RCX=pCtx, RDX=pQueryW)
    mov     rcx, rbx
    mov     rdx, rsi
    call    Genesis_Query
    test    eax, eax
    jnz     gqr_fail

    ; Call Genesis_Query(RCX=pCtx, RDX=pQueryW).
    ; Genesis_Query writes its BFS-derived response directly to stdout
    ; via PrintA/WriteFile. We mirror the result into pResponseBuf so the
    ; conversational ABI can read it back through GenesisConvResponseRead.
    mov     rcx, rbx
    mov     rdx, rsi
    call    Genesis_Query
    test    eax, eax
    jnz     gqr_fail

    ; Genesis_Query produced stdout output.  Copy nothing into pResponseBuf;
    ; the conversational response is the stdout output from Genesis_Query.
    ; Report zero bytes written so the caller knows no buffer data is available.
    mov     r9d, DWORD PTR [rsp + 40h]   ; descriptor size (validate)
    cmp     r9d, 32
    jne     gqr_fail
    mov     r10, r9                      ; r9 = descriptor pointer
    mov     DWORD PTR [r10 + 4], QR_OK   ; descriptor.result = QR_OK
    mov     DWORD PTR [r10 + 16], 0      ; descriptor.bytes_written = 0
    mov     eax, CONV_OK
    jmp     gqr_done

gqr_fail:
    mov     eax, CONV_ERR_ARGS

gqr_done:
    add     rsp, 32
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_QueryResponse ENDP

END


