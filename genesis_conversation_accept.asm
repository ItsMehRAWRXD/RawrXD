; ==============================================================================
; genesis_conversation_accept.asm — Native Conversational Acceptance Test Host
; Pure MASM x64 | Zero-CRT | Kernel32 Only | Windows x64 ABI
;
; Directly invokes the Genesis conversational ABI without relying on the CLI parser.
; Tests session lifecycle, natural-language submission, response retrieval,
; multi-turn context, flash mode switching, and clean shutdown.
;
; Link: ml64 /c /Zi /Fo genesis_conversation_accept.obj genesis_conversation_accept.asm
;       link /NOLOGO /MACHINE:X64 /SUBSYSTEM:CONSOLE /ENTRY:mainCRTStartup
;           /NODEFAULTLIB genesis_conversation_accept.obj <genesis objects> kernel32.lib
; ==============================================================================

INCLUDE genesis_g19.inc

; ------------------------------------------------------------------------------
; Imported Genesis procedures
; ------------------------------------------------------------------------------
EXTERNDEF Genesis_Create:PROC
EXTERNDEF Genesis_Destroy:PROC
EXTERNDEF Genesis_LearnText:PROC
EXTERNDEF Genesis_Load:PROC
EXTERNDEF GenesisConvSessionCreate:PROC
EXTERNDEF GenesisConvSessionDestroy:PROC
EXTERNDEF GenesisConvSetFlashMode:PROC
EXTERNDEF GenesisConvGetFlashMode:PROC
EXTERNDEF GenesisConvSubmit:PROC
EXTERNDEF GenesisConvResponseRead:PROC
EXTERNDEF GenesisConvGetCapabilities:PROC
EXTERNDEF GenesisConvGetMetrics:PROC
EXTERNDEF GenesisConvCancel:PROC
EXTERNDEF GetConvLastError:PROC
EXTERNDEF PrintA:PROC
EXTERNDEF PrintU32:PROC
EXTERNDEF GetStdHandle:PROC
EXTERNDEF ExitProcess:PROC
EXTERNDEF GetProcessHeap:PROC
EXTERNDEF HeapAlloc:PROC
EXTERNDEF HeapFree:PROC
EXTERNDEF VirtualAlloc:PROC
EXTERNDEF VirtualFree:PROC
EXTERNDEF CreateFileW:PROC
EXTERNDEF WriteFile:PROC
EXTERNDEF CloseHandle:PROC
EXTERNDEF AddVectoredExceptionHandler:PROC

; ------------------------------------------------------------------------------
; Constants
; ------------------------------------------------------------------------------
STD_OUTPUT_HANDLE       EQU -11
GENERIC_WRITE           EQU 40000000h
FILE_SHARE_READ         EQU 00000001h
CREATE_ALWAYS           EQU 2
FILE_ATTRIBUTE_NORMAL   EQU 00000080h
INVALID_HANDLE_VALUE    EQU -1
MEM_COMMIT              EQU 00001000h
MEM_RESERVE             EQU 00002000h
MEM_RELEASE             EQU 00008000h
PAGE_READWRITE          EQU 04h

CTX_SIZE                EQU 1000000     ; 1 MB for GENESIS_CTX arenas
SESSION_SIZE            EQU 4096        ; For GENESIS_CONV_SESSION
RESPONSE_SIZE           EQU 8192        ; Response read buffer

; ------------------------------------------------------------------------------
; Exported entry point
; ------------------------------------------------------------------------------
PUBLIC mainCRTStartup

.DATA
ALIGN 8
responseBuffer  BYTE RESPONSE_SIZE DUP(?)
ALIGN 8
vehRecord       BYTE 256 DUP(0)
vehPath         WORD 'g','c','0','0','1','_','v','e','h','.','b','i','n',0
szBanner        BYTE "=== Genesis Native Conversational Acceptance Test ===", 13, 10, 0
szBannerL       EQU $-szBanner

szTestPass      BYTE "[PASS] ", 0
szTestFail      BYTE "[FAIL] ", 0
szTestLabel     BYTE "sess_create_ret=0x", 0
szNewline       BYTE 13, 10, 0

szCtxCreate     BYTE "Create CTX...", 0
szCtxLearn      BYTE "Learn corpus...", 0
szSessCreate    BYTE "Create session...", 0
szSessFlash     BYTE "Set flash mode...", 0
szSubmit        BYTE "Submit query: ", 0
szResponse      BYTE "Response: ", 0
szCapabilities  BYTE "Capabilities: ", 0
szMetrics       BYTE "Metrics: ", 0
szDestroy       BYTE "Destroy session...", 0
szCtxDestroy    BYTE "Destroy CTX...", 0
szDone          BYTE "=== All tests complete ===", 13, 10, 0
szVeh           BYTE "VEH_CAPTURED code=", 0
szVehAddr       BYTE " address=", 0
szVehRip        BYTE " rip=", 0
szVehRsp        BYTE " rsp=", 0
szVehBytes      BYTE " bytes=", 0
szVehNl         BYTE 13, 10, 0

szFailCreate    BYTE "FAIL: Genesis_Create returned 0", 13, 10, 0
szFailLearn     BYTE "FAIL: Genesis_LearnText returned non-zero", 13, 10, 0
szFailSess      BYTE "FAIL: GenesisConvSessionCreate returned 0", 13, 10, 0
szFailSubmit    BYTE "FAIL: GenesisConvSubmit returned non-zero", 13, 10, 0
szFailRead      BYTE "FAIL: GenesisConvResponseRead returned 0", 13, 10, 0

szQ1            DW 'c', 'a', 't', ' ', 'm', 'a', 't', 0
szQ1Len         EQU ($ - szQ1) / 2
szQ2            DW 'd', 'o', 'g', ' ', 'r', 'u', 'n', 0
szQ2Len         EQU ($ - szQ2) / 2
szQ3            DW 'v', 'e', 'l', 't', 'r', 'i', 'n', ' ', 'w', 'i', 'n', 'd', 0
szQ3Len         EQU ($ - szQ3) / 2

szFlashMode     BYTE "Flash mode: ", 0

; Test corpus path (UTF-16)
wcCorpus        DW 'a', 'c', 'c', 'e', 'p', 't', 'a', 'n', 'c', 'e', '\', 'r', 'u', 'n', 't', 'i', 'm', 'e'
                DW '\', 'g', 'e', 'n', 'e', 'r', 'a', 'l', 'i', 'z', 'e', 'd', '.', 'r', 'a', 'm', 'f', 0
wcCorpusLen     EQU ($ - wcCorpus) / 2

.CODE

; Acceptance-only first-chance capture.  The handler does not recover, alter
; registers, or change Genesis state; it records CONTEXT and continues the
; normal exception search.
VehCapture PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    mov     rbx, rcx                    ; EXCEPTION_POINTERS
    mov     rsi, QWORD PTR [rbx+8]      ; CONTEXT*
    lea     rbx, vehRecord
    mov     eax, DWORD PTR [rcx]        ; ExceptionCode
    mov     DWORD PTR [rbx], eax
    mov     rax, QWORD PTR [rcx]        ; record pointer
    mov     rax, QWORD PTR [rax+10h]
    mov     QWORD PTR [rbx+8], rax      ; ExceptionAddress
    mov     rax, QWORD PTR [rsi+0F8h]
    mov     QWORD PTR [rbx+10h], rax    ; RIP
    mov     rax, QWORD PTR [rsi+98h]
    mov     QWORD PTR [rbx+18h], rax    ; RSP
    mov     eax, DWORD PTR [rsi+44h]
    mov     DWORD PTR [rbx+20h], eax    ; EFLAGS
    mov     rax, QWORD PTR [rsi+78h]
    mov     QWORD PTR [rbx+28h], rax    ; RAX
    mov     rax, QWORD PTR [rsi+80h]
    mov     QWORD PTR [rbx+30h], rax    ; RCX
    mov     rax, QWORD PTR [rsi+88h]
    mov     QWORD PTR [rbx+38h], rax    ; RDX
    mov     rax, QWORD PTR [rsi+90h]
    mov     QWORD PTR [rbx+40h], rax    ; RBX
    mov     rax, QWORD PTR [rsi+0A0h]
    mov     QWORD PTR [rbx+48h], rax    ; RBP
    mov     rax, QWORD PTR [rsi+0A8h]
    mov     QWORD PTR [rbx+50h], rax    ; RSI
    mov     rax, QWORD PTR [rsi+0B0h]
    mov     QWORD PTR [rbx+58h], rax    ; RDI
    mov     rax, QWORD PTR [rsi+0B8h]
    mov     QWORD PTR [rbx+60h], rax
    mov     rax, QWORD PTR [rsi+0C0h]
    mov     QWORD PTR [rbx+68h], rax
    mov     rax, QWORD PTR [rsi+0C8h]
    mov     QWORD PTR [rbx+70h], rax
    mov     rax, QWORD PTR [rsi+0D0h]
    mov     QWORD PTR [rbx+78h], rax
    mov     rax, QWORD PTR [rsi+0D8h]
    mov     QWORD PTR [rbx+80h], rax
    mov     rax, QWORD PTR [rsi+0E0h]
    mov     QWORD PTR [rbx+88h], rax
    mov     rax, QWORD PTR [rsi+0E8h]
    mov     QWORD PTR [rbx+90h], rax
    mov     rax, QWORD PTR [rsi+0F0h]
    mov     QWORD PTR [rbx+98h], rax
    ; Persist the fixed record without calling Genesis code.  This is an
    ; acceptance-only Kernel32 evidence path; the exception still propagates.
    lea     rcx, vehPath
    mov     edx, GENERIC_WRITE
    mov     r8d, FILE_SHARE_READ
    xor     r9d, r9d
    mov     QWORD PTR [rsp+20h], CREATE_ALWAYS
    mov     DWORD PTR [rsp+28h], FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp+30h], 0
    call    CreateFileW
    cmp     rax, INVALID_HANDLE_VALUE
    je      veh_continue
    mov     QWORD PTR [vehRecord+0B8h], rax
    mov     rcx, rax
    lea     rdx, vehRecord
    mov     r8d, 0B0h
    lea     r9, [rsp+38h]
    mov     QWORD PTR [rsp+38h], 0
    mov     QWORD PTR [rsp+40h], 0
    call    WriteFile
    mov     rcx, QWORD PTR [vehRecord+0B8h]
    call    CloseHandle
veh_continue:
    mov     eax, 1                      ; EXCEPTION_CONTINUE_SEARCH
    add     rsp, 28h
    pop     rsi
    pop     rbx
    ret
VehCapture ENDP

; ------------------------------------------------------------------------------
; PrintStr — RCX = hHandle, RDX = pStrA -> preserves RAX
; ------------------------------------------------------------------------------
PrintStr PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov     rbx, rcx
    mov     rsi, rdx
    call    PrintA
    add     rsp, 28h
    pop     rsi
    pop     rbx
    ret
PrintStr ENDP

; ------------------------------------------------------------------------------
; PrintU32Str — RCX = hHandle, RDX = value -> prints U32 followed by newline
; ------------------------------------------------------------------------------
PrintU32Str PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov     rbx, rcx
    mov     rcx, rbx
    call    PrintU32
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA
    add     rsp, 28h
    pop     rbx
    ret
PrintU32Str ENDP

; ------------------------------------------------------------------------------
; mainCRTStartup — Zero-CRT entry point
; ------------------------------------------------------------------------------
mainCRTStartup PROC FRAME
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
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov     r12, 0                      ; r12 = overall exit code (0 = success)

    ; Get stdout handle
    mov     ecx, STD_OUTPUT_HANDLE
    call    GetStdHandle
    mov     rbx, rax                    ; rbx = hStdOut (nonvolatile)
    test    rax, rax
    jz      mcs_exit_fail

    ; Print banner
    mov     rcx, rbx
    lea     rdx, szBanner
    call    PrintA

    ; =========================================================================
    ; Step 1: Create GENESIS_CTX
    ; =========================================================================
    mov     rcx, rbx
    lea     rdx, szCtxCreate
    call    PrintA

    ; Allocate CTX memory
    mov     rcx, CTX_SIZE
    mov     rdx, PAGE_READWRITE
    mov     r8d, MEM_RESERVE or MEM_COMMIT
    mov     r9d, PAGE_READWRITE
    call    VirtualAlloc
    test    rax, rax
    jz      mcs_fail_ctx_alloc
    mov     r13, rax                    ; r13 = pCtx (nonvolatile)

    ; Genesis_Create(RCX=pCtx)
    mov     rcx, r13
    call    Genesis_Create
    test    eax, eax
    jnz     mcs_fail_ctx_init       ; non-zero = error

    mov     rcx, rbx
    lea     rdx, szTestPass
    call    PrintA
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA

    ; =========================================================================
    ; Step 2: Learn test corpus
    ; =========================================================================
    mov     rcx, rbx
    lea     rdx, szCtxLearn
    call    PrintA

    ; Load persisted knowledge for the GC001 RAMF-grounding gate.
    xor     ecx, ecx                    ; first-chance VEH
    lea     rdx, VehCapture
    call    AddVectoredExceptionHandler
    test    rax, rax
    jz      mcs_fail_learn
    mov     rcx, r13
    lea     rdx, wcCorpus
    call    Genesis_Load
    test    eax, eax
    jnz     mcs_fail_learn
    mov     rcx, rbx
    lea     rdx, szTestPass
    call    PrintA
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA

    ; =========================================================================
    ; Step 3: Create conversation session
    ; =========================================================================
    mov     rcx, rbx
    lea     rdx, szSessCreate
    call    PrintA

    ; Allocate session buffer
    xor     ecx, ecx                        ; lpAddress = NULL
    mov     rdx, SESSION_SIZE               ; dwSize
    mov     r8d, MEM_RESERVE or MEM_COMMIT   ; flAllocationType
    mov     r9d, PAGE_READWRITE              ; flProtect
    call    VirtualAlloc
    test    rax, rax
    jz      mcs_fail_sess_alloc
    mov     r14, rax                    ; r14 = pSession (nonvolatile)

    ; GenesisConvSessionCreate(RCX=pBuf, RDX=bufSize)
    mov     rcx, r14
    mov     rdx, SESSION_SIZE
    call    GenesisConvSessionCreate
    mov     r15, rax                 ; save return value
    test    eax, eax
    jz      mcs_fail_sess_create    ; zero = failure

    mov     rcx, rbx
    lea     rdx, szTestPass
    call    PrintA
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA

    ; =========================================================================
    ; Step 4: Associate ctx with session
    ; =========================================================================
    ; Session layout: offset 48h = pCtx
    mov     QWORD PTR [r14 + 48h], r13  ; session.pCtx = pCtx

    ; =========================================================================
    ; Step 5: Test flash mode switching
    ; =========================================================================
    mov     rcx, rbx
    lea     rdx, szSessFlash
    call    PrintA

    ; Set flash mode to FLASH++ (mode 2)
    mov     rcx, r14
    mov     edx, 2                      ; FLASH_MODE_PLUSPLUS
    call    GenesisConvSetFlashMode
    test    eax, eax
    jz      mcs_fail_flash

    ; Get flash mode back
    mov     rcx, r14
    call    GenesisConvGetFlashMode
    cmp     eax, 2
    jne     mcs_fail_flash_verify

    mov     rcx, rbx
    lea     rdx, szTestPass
    call    PrintA
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA

    ; =========================================================================
    ; Step 6: Submit queries and read responses (multi-turn)
    ; =========================================================================
    ; Query 1: "cat mat"
    mov     rcx, rbx
    lea     rdx, szSubmit
    call    PrintA
    mov     rcx, rbx
    lea     rdx, szQ1
    call    PrintA
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA

    mov     rcx, r14
    lea     rdx, szQ1
    mov     r8d, szQ1Len
    call    GenesisConvSubmit
    test    eax, eax
    jnz     mcs_fail_submit1

    ; Read response
    mov     rcx, r14
    lea     rdx, responseBuffer          ; dedicated response buffer
    mov     r8d, RESPONSE_SIZE
    call    GenesisConvResponseRead
    test    eax, eax
    jz      mcs_fail_read1

    mov     rcx, rbx
    lea     rdx, szResponse
    call    PrintA
    mov     rcx, rbx
    lea     rdx, responseBuffer
    call    PrintA
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA

    ; Query 2: "dog run"
    mov     rcx, rbx
    lea     rdx, szSubmit
    call    PrintA
    mov     rcx, rbx
    lea     rdx, szQ2
    call    PrintA
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA

    mov     rcx, r14
    lea     rdx, szQ2
    mov     r8d, szQ2Len
    call    GenesisConvSubmit
    test    eax, eax
    jnz     mcs_fail_submit2

    mov     rcx, r14
    lea     rdx, responseBuffer
    mov     r8d, RESPONSE_SIZE
    call    GenesisConvResponseRead
    test    eax, eax
    jz      mcs_fail_read2

    mov     rcx, rbx
    lea     rdx, szResponse
    call    PrintA
    mov     rcx, rbx
    lea     rdx, responseBuffer
    call    PrintA
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA

    ; Query 3: "veltrin wind" (compositional reasoning)
    mov     rcx, rbx
    lea     rdx, szSubmit
    call    PrintA
    mov     rcx, rbx
    lea     rdx, szQ3
    call    PrintA
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA

    mov     rcx, r14
    lea     rdx, szQ3
    mov     r8d, szQ3Len
    call    GenesisConvSubmit
    test    eax, eax
    jnz     mcs_fail_submit3

    mov     rcx, r14
    lea     rdx, responseBuffer
    mov     r8d, RESPONSE_SIZE
    call    GenesisConvResponseRead
    test    eax, eax
    jz      mcs_fail_read3

    mov     rcx, rbx
    lea     rdx, szResponse
    call    PrintA
    mov     rcx, rbx
    lea     rdx, responseBuffer
    call    PrintA
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA

    ; =========================================================================
    ; Step 7: Test capabilities
    ; =========================================================================
    mov     rcx, rbx
    lea     rdx, szCapabilities
    call    PrintA

    ; Allocate caps buffer on stack
    sub     rsp, 32
    mov     rcx, rsp
    mov     rdx, 32
    call    GenesisConvGetCapabilities
    test    eax, eax
    jz      mcs_fail_caps

    mov     rcx, rbx
    mov     rax, QWORD PTR [rsp]        ; caps_mask
    mov     rcx, rbx
    call    PrintU32
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA
    add     rsp, 32

    ; =========================================================================
    ; Step 8: Clean up
    ; =========================================================================
    mov     rcx, rbx
    lea     rdx, szDestroy
    call    PrintA

    mov     rcx, r14
    call    GenesisConvSessionDestroy
    test    eax, eax
    jz      mcs_fail_sess_destroy

    ; The session header is caller-owned; release it after the ABI has freed
    ; its subordinate buffers.  Clear the register so failure/exit cleanup
    ; cannot attempt a second release.
    mov     rcx, r14
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
    xor     r14d, r14d

    mov     rcx, rbx
    lea     rdx, szTestPass
    call    PrintA
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA

    mov     rcx, rbx
    lea     rdx, szCtxDestroy
    call    PrintA

    mov     rcx, r13
    call    Genesis_Destroy

    mov     rcx, r13
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree

    mov     rcx, rbx
    lea     rdx, szDone
    call    PrintA

    mov     ecx, 0
    call    ExitProcess

; =============================================================================
; Failure paths
; =============================================================================
mcs_fail_ctx_alloc:
    mov     rcx, rbx
    lea     rdx, szFailCreate
    call    PrintA
    jmp     mcs_exit_fail

mcs_fail_ctx_init:
    mov     rcx, rbx
    lea     rdx, szFailCreate
    call    PrintA
    mov     rcx, r13
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
    jmp     mcs_exit_fail

mcs_fail_learn:
    mov     rcx, rbx
    lea     rdx, szFailLearn
    call    PrintA
    jmp     mcs_cleanup_ctx

mcs_fail_sess_alloc:
    mov     rcx, rbx
    lea     rdx, szFailSess
    call    PrintA
    jmp     mcs_cleanup_ctx

mcs_fail_sess_create:
    mov     rcx, rbx
    lea     rdx, szFailSess
    call    PrintA
    ; Free the session buffer since session creation failed
    mov     rcx, r14
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
    mov     r14, 0       ; Prevent double-free in cleanup
    jmp     mcs_cleanup_ctx
    mov     rcx, r14
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
    jmp     mcs_cleanup_ctx

mcs_fail_flash:
    mov     rcx, rbx
    lea     rdx, szTestFail
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_flash_verify:
    mov     rcx, rbx
    lea     rdx, szTestFail
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_submit1:
    mov     rcx, rbx
    lea     rdx, szFailSubmit
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_read1:
    mov     rcx, rbx
    lea     rdx, szFailRead
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_submit2:
    mov     rcx, rbx
    lea     rdx, szFailSubmit
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_read2:
    mov     rcx, rbx
    lea     rdx, szFailRead
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_submit3:
    mov     rcx, rbx
    lea     rdx, szFailSubmit
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_read3:
    mov     rcx, rbx
    lea     rdx, szFailRead
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_caps:
    mov     rcx, rbx
    lea     rdx, szTestFail
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_sess_destroy:
    mov     rcx, rbx
    lea     rdx, szTestFail
    call    PrintA
    jmp     mcs_cleanup_all

mcs_cleanup_all:
    mov     rcx, r14
    call    GenesisConvSessionDestroy

mcs_cleanup_ctx:
    mov     rcx, r13
    call    Genesis_Destroy
    mov     rcx, r13
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
    mov     rcx, r14
    test    rcx, rcx
    jz      mcs_exit_fail
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree

mcs_exit_fail:
    mov     ecx, 1
    call    ExitProcess

mainCRTStartup ENDP

END
