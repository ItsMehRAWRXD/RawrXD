; ==============================================================================
; genesis_conversation_accept.asm - Genesis GC001 Acceptance Test Host
; Pure MASM x64 | Zero-CRT | Kernel32 Only | Windows x64 ABI
;
; Exercises context creation, corpus ingestion, CSR compaction, session
; lifecycle, flash modes, seven queries, capabilities, metrics and shutdown.
; Every Genesis call is checked for nonvolatile register preservation.
; ==============================================================================

INCLUDE genesis_g19.inc

EXTERNDEF GenesisConvSessionCreate:PROC
EXTERNDEF GenesisConvSessionDestroy:PROC
EXTERNDEF GenesisConvSetFlashMode:PROC
EXTERNDEF GenesisConvGetFlashMode:PROC
EXTERNDEF GenesisConvSubmit:PROC
EXTERNDEF GenesisConvResponseRead:PROC
EXTERNDEF GenesisConvGetCapabilities:PROC
EXTERNDEF GenesisConvGetMetrics:PROC
EXTERNDEF GenesisConvCancel:PROC
EXTERNDEF ResponseContains:PROC
EXTERNDEF ComputeSha256:PROC
EXTERNDEF AddVectoredExceptionHandler:PROC
EXTERNDEF RemoveVectoredExceptionHandler:PROC

PUBLIC mainCRTStartup

RESPONSE_SIZE EQU 8192
SESSION_SIZE  EQU 4096

; Calls fn with RCX/RDX/R8 and verifies that nonvolatile registers survive.
ABI MACRO fn
    lea     rax, fn
    call    AbiCall
ENDM

CHECK MACRO cond, label_
    LOCAL ok
    j&cond  ok
    lea     rcx, label_
    jmp     Fail
ok:
ENDM

PASS MACRO label_
    lea     rcx, label_
    call    Pass
ENDM

WIDE MACRO name, text_
name&A DB text_, 0
name&N EQU $ - name&A
name DW name&N DUP(0)
ENDM

WIDEN MACRO name
    lea     rcx, name&A
    lea     rdx, name
    call    Widen
ENDM

.DATA
ALIGN 8
hOut        DQ 0
hVeh        DQ 0
abiRsp      DQ 0
abiRegs     DQ 8 DUP(0)
ctx         GENESIS_CTX <>
ALIGN 16
session     BYTE SESSION_SIZE DUP(0)
response    BYTE RESPONSE_SIZE DUP(0)
caps        DQ 3 DUP(0)
metrics     DD 8 DUP(0)
digest      BYTE 32 DUP(0)
hexBuf      BYTE 20 DUP(0)

szBanner    DB "=== Genesis Native Conversational Acceptance Test ===", 13, 10, 0
szPass      DB "[PASS] ", 0
szFail      DB "[FAIL] ", 0
szNl        DB 13, 10, 0
szArrow     DB " -> ", 0
szDone      DB "=== All tests complete ===", 13, 10, 0
szAbi       DB "ABI: nonvolatile register or stack corrupted", 0
szFault     DB "[FAULT] code=0x", 0
szRip       DB " rip=0x", 0
szBase      DB " base=0x", 0

lCreate     DB "Genesis_Create", 0
lLearn      DB "Genesis_LearnText", 0
lSha        DB "ComputeSha256", 0
lCsr        DB "Genesis_CompactCsr", 0
lSession    DB "GenesisConvSessionCreate", 0
lFlash      DB "flash mode", 0
lQuery      DB "query", 0
lDepth      DB "flash mode depth", 0
lCaps       DB "GenesisConvGetCapabilities", 0
lMetrics    DB "GenesisConvGetMetrics", 0
lCancel     DB "GenesisConvCancel", 0
lDestroy    DB "GenesisConvSessionDestroy", 0
lCtxFree    DB "Genesis_Destroy", 0
lSource     DB "Genesis_LearnSource", 0
lPersist    DB "Genesis_Save/Genesis_Load", 0

szAbc       DB "abc", 0
shaAbc      DB 0BAh,078h,016h,0BFh,08Fh,001h,0CFh,0EAh,041h,041h,040h,0DEh,05Dh,0AEh,022h,023h
            DB 0B0h,003h,061h,0A3h,096h,017h,07Ah,09Ch,0B4h,010h,0FFh,061h,0F2h,000h,015h,0ADh

eVeltrin    DB "veltrin", 0
eNorvak     DB "norvak", 0
eWind       DB "wind", 0
eSelmar     DB "selmar", 0
eAir        DB "air", 0
eDivisor    DB "divisor", 0
eAbstain    DB "I don't know", 0

ALIGN 8
WIDE pGcd, "acceptance\runtime\gcd_corpus.txt"
WIDE pVel, "acceptance\runtime\veltrin_corpus.txt"
WIDE pState, "build\genesis\accept_state.ramf"
WIDE q1, "veltrin norvak"
WIDE q2, "norvak wind"
WIDE q3, "veltrin wind"
WIDE q4, "What is a veltrin?"
WIDE q5, "What is wind?"
WIDE q6, "What does Veltrin indirectly belong to?"
WIDE q7, "What color is a veltrin?"
WIDE q8, "What is GCD?"

; label, wide query, length, up to three required substrings
ALIGN 8
Queries LABEL QWORD
    DQ q1A, q1, q1N - 1, eVeltrin, eNorvak, 0
    DQ q2A, q2, q2N - 1, eNorvak, eWind, 0
    DQ q3A, q3, q3N - 1, eVeltrin, eNorvak, eWind
    DQ q4A, q4, q4N - 1, eVeltrin, eWind, 0
    DQ q5A, q5, q5N - 1, eWind, eAir, 0
    DQ q6A, q6, q6N - 1, eSelmar, 0, 0
    DQ q7A, q7, q7N - 1, eAbstain, 0, 0
    DQ q8A, q8, q8N - 1, eDivisor, 0, 0
    DQ 0

.CODE

; Emit: RCX = string
Emit PROC
    mov     rdx, rcx
    mov     rcx, hOut
    jmp     PrintA
Emit ENDP

Pass PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG
    mov     rbx, rcx
    lea     rcx, szPass
    call    Emit
    mov     rcx, rbx
    call    Emit
    lea     rcx, szNl
    call    Emit
    add     rsp, 20h
    pop     rbx
    ret
Pass ENDP

Fail PROC
    and     rsp, -16
    sub     rsp, 30h
    mov     QWORD PTR [rsp + 20h], rcx
    lea     rcx, szFail
    call    Emit
    mov     rcx, QWORD PTR [rsp + 20h]
    call    Emit
    lea     rcx, szNl
    call    Emit
    mov     ecx, 1
    call    ExitProcess
Fail ENDP

; AbiCall: RAX = target, RCX/RDX/R8 = arguments -> RAX = result
AbiCall PROC FRAME
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    lea     r10, abiRegs
    mov     [r10], rbx
    mov     [r10 + 8], rbp
    mov     [r10 + 16], rsi
    mov     [r10 + 24], rdi
    mov     [r10 + 32], r12
    mov     [r10 + 40], r13
    mov     [r10 + 48], r14
    mov     [r10 + 56], r15
    mov     abiRsp, rsp
    call    rax
    cmp     rsp, abiRsp
    jne     abi_bad
    lea     r10, abiRegs
    cmp     rbx, [r10]
    jne     abi_bad
    cmp     rbp, [r10 + 8]
    jne     abi_bad
    cmp     rsi, [r10 + 16]
    jne     abi_bad
    cmp     rdi, [r10 + 24]
    jne     abi_bad
    cmp     r12, [r10 + 32]
    jne     abi_bad
    cmp     r13, [r10 + 40]
    jne     abi_bad
    cmp     r14, [r10 + 48]
    jne     abi_bad
    cmp     r15, [r10 + 56]
    jne     abi_bad
    add     rsp, 28h
    ret
abi_bad:
    lea     rcx, szAbi
    jmp     Fail
AbiCall ENDP

; Widen: RCX = ASCII, RDX = UTF-16 destination
Widen PROC
w_loop:
    movzx   eax, BYTE PTR [rcx]
    mov     WORD PTR [rdx], ax
    inc     rcx
    add     rdx, 2
    test    eax, eax
    jnz     w_loop
    ret
Widen ENDP

; OutHex: RCX = value
OutHex PROC
    lea     rdx, hexBuf
    mov     r8d, 16
oh_loop:
    rol     rcx, 4
    mov     eax, ecx
    and     eax, 0Fh
    cmp     eax, 10
    jb      oh_digit
    add     eax, 7
oh_digit:
    add     eax, '0'
    mov     BYTE PTR [rdx], al
    inc     rdx
    dec     r8d
    jnz     oh_loop
    mov     BYTE PTR [rdx], 0
    lea     rcx, hexBuf
    jmp     Emit
OutHex ENDP

; First-fault diagnostics. Reports the fault and lets it propagate.
FaultHandler PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG
    mov     rbx, rcx
    mov     rax, QWORD PTR [rbx]
    mov     eax, DWORD PTR [rax]
    test    eax, 80000000h
    jz      fh_ret
    lea     rcx, szFault
    call    Emit
    mov     rax, QWORD PTR [rbx]
    mov     ecx, DWORD PTR [rax]
    call    OutHex
    lea     rcx, szRip
    call    Emit
    mov     rax, QWORD PTR [rbx + 8]
    mov     rcx, QWORD PTR [rax + 0F8h]
    call    OutHex
    lea     rcx, szBase
    call    Emit
    lea     rcx, mainCRTStartup
    call    OutHex
    lea     rcx, szNl
    call    Emit
fh_ret:
    xor     eax, eax
    add     rsp, 20h
    pop     rbx
    ret
FaultHandler ENDP

; Ask: RCX = wide query, EDX = length. Leaves the answer in response.
Ask PROC FRAME
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    mov     r8d, edx
    mov     rdx, rcx
    lea     rcx, session
    ABI     GenesisConvSubmit
    test    eax, eax
    CHECK   z, lQuery
    lea     rcx, session
    lea     rdx, response
    mov     r8d, RESPONSE_SIZE
    ABI     GenesisConvResponseRead
    test    eax, eax
    CHECK   nz, lQuery
    add     rsp, 28h
    ret
Ask ENDP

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
    sub     rsp, 30h
    .ALLOCSTACK 30h
    .ENDPROLOG

    mov     ecx, STD_OUTPUT_HANDLE
    call    GetStdHandle
    mov     hOut, rax
    lea     rcx, szBanner
    call    Emit

    mov     ecx, 1
    lea     rdx, FaultHandler
    call    AddVectoredExceptionHandler
    mov     hVeh, rax
    test    rax, rax
    CHECK   nz, lCreate

    WIDEN   pGcd
    WIDEN   pVel
    WIDEN   pState
    WIDEN   q1
    WIDEN   q2
    WIDEN   q3
    WIDEN   q4
    WIDEN   q5
    WIDEN   q6
    WIDEN   q7
    WIDEN   q8

    ; Context lifecycle
    xor     ecx, ecx
    ABI     Genesis_Create
    cmp     eax, GEN_ERR_ARGS
    CHECK   e, lCreate
    lea     rbx, ctx
    mov     rax, hOut
    mov     [rbx].GENESIS_CTX.hStdOut, rax
    mov     rcx, rbx
    ABI     Genesis_Create
    test    eax, eax
    CHECK   z, lCreate
    mov     rax, hOut
    cmp     [rbx].GENESIS_CTX.hStdOut, rax
    CHECK   e, lCreate
    PASS    lCreate

    ; Provenance digest known-answer test
    lea     rcx, szAbc
    mov     edx, 3
    lea     r8, digest
    ABI     ComputeSha256
    lea     rsi, digest
    lea     rdi, shaAbc
    mov     ecx, 32
    cld
    repe    cmpsb
    CHECK   e, lSha
    PASS    lSha

    ; Ingestion
    mov     rcx, rbx
    lea     rdx, pGcd
    ABI     Genesis_LearnText
    test    eax, eax
    CHECK   z, lLearn
    mov     r12d, [rbx].GENESIS_CTX.concept_count
    test    r12d, r12d
    CHECK   nz, lLearn
    mov     rcx, rbx
    lea     rdx, pVel
    ABI     Genesis_LearnText
    test    eax, eax
    CHECK   z, lLearn
    cmp     [rbx].GENESIS_CTX.concept_count, r12d
    CHECK   a, lLearn
    cmp     DWORD PTR [rbx].GENESIS_CTX.prov_count, 2
    CHECK   e, lLearn
    cmp     QWORD PTR [rbx].GENESIS_CTX.authoritative_generation, 2
    CHECK   e, lLearn
    PASS    lLearn

    ; Graph compaction
    cmp     DWORD PTR [rbx].GENESIS_CTX.csr_dirty, 1
    CHECK   e, lCsr
    mov     rcx, rbx
    ABI     Genesis_CompactCsr
    test    eax, eax
    CHECK   z, lCsr
    cmp     DWORD PTR [rbx].GENESIS_CTX.csr_dirty, 0
    CHECK   e, lCsr
    mov     eax, [rbx].GENESIS_CTX.edge_count
    test    eax, eax
    CHECK   nz, lCsr
    cmp     eax, [rbx].GENESIS_CTX.triple_count
    CHECK   e, lCsr
    mov     ecx, [rbx].GENESIS_CTX.concept_count
    mov     rdx, [rbx].GENESIS_CTX.pRowPtr
    cmp     eax, DWORD PTR [rdx + rcx*4]
    CHECK   e, lCsr
    PASS    lCsr

    ; Persist the graph and continue from a freshly loaded context.
    mov     rcx, rbx
    lea     rdx, pState
    ABI     Genesis_Save
    test    eax, eax
    CHECK   z, lPersist
    mov     r12d, [rbx].GENESIS_CTX.concept_count
    mov     rcx, rbx
    ABI     Genesis_Destroy
    mov     rcx, rbx
    ABI     Genesis_Create
    test    eax, eax
    CHECK   z, lPersist
    mov     rcx, rbx
    lea     rdx, pState
    ABI     Genesis_Load
    test    eax, eax
    CHECK   z, lPersist
    cmp     [rbx].GENESIS_CTX.concept_count, r12d
    CHECK   e, lPersist
    mov     rcx, rbx
    ABI     Genesis_Verify
    test    eax, eax
    CHECK   z, lPersist
    lea     rcx, pState
    call    DeleteFileW
    PASS    lPersist

    ; Session
    lea     r13, session
    mov     rcx, r13
    mov     edx, 16
    ABI     GenesisConvSessionCreate
    test    rax, rax
    CHECK   z, lSession
    mov     rcx, r13
    mov     edx, SESSION_SIZE
    ABI     GenesisConvSessionCreate
    cmp     rax, r13
    CHECK   e, lSession
    mov     QWORD PTR [r13 + 48h], rbx
    PASS    lSession

    ; Flash mode
    mov     rcx, r13
    mov     edx, 6
    ABI     GenesisConvSetFlashMode
    test    eax, eax
    CHECK   z, lFlash
    mov     rcx, r13
    mov     edx, 2
    ABI     GenesisConvSetFlashMode
    cmp     eax, 1
    CHECK   e, lFlash
    mov     rcx, r13
    ABI     GenesisConvGetFlashMode
    cmp     eax, 2
    CHECK   e, lFlash
    PASS    lFlash

    ; Queries
    lea     rsi, Queries
m_query:
    mov     rcx, QWORD PTR [rsi]
    test    rcx, rcx
    jz      m_queried
    call    Emit
    lea     rcx, szArrow
    call    Emit
    mov     rcx, QWORD PTR [rsi + 8]
    mov     edx, DWORD PTR [rsi + 16]
    call    Ask
    lea     rcx, response
    call    Emit
    lea     rcx, szNl
    call    Emit
    mov     edi, 24
m_expect:
    mov     rdx, QWORD PTR [rsi + rdi]
    test    rdx, rdx
    jz      m_next
    lea     rcx, response
    call    ResponseContains
    test    eax, eax
    CHECK   nz, lQuery
    add     edi, 8
    cmp     edi, 48
    jb      m_expect
m_next:
    add     rsi, 48
    jmp     m_query
m_queried:
    PASS    lQuery

    ; The shallowest mode stops after one hop.
    mov     rcx, r13
    xor     edx, edx
    ABI     GenesisConvSetFlashMode
    cmp     eax, 1
    CHECK   e, lDepth
    lea     rcx, q6
    mov     edx, q6N - 1
    call    Ask
    lea     rcx, response
    lea     rdx, eNorvak
    call    ResponseContains
    test    eax, eax
    CHECK   nz, lDepth
    lea     rcx, response
    lea     rdx, eSelmar
    call    ResponseContains
    test    eax, eax
    CHECK   z, lDepth
    PASS    lDepth

    lea     rcx, caps
    mov     edx, 24
    ABI     GenesisConvGetCapabilities
    cmp     eax, 1
    CHECK   e, lCaps
    mov     rax, QWORD PTR caps
    and     eax, 3
    cmp     eax, 3
    CHECK   e, lCaps
    cmp     DWORD PTR caps + 20, 6
    CHECK   e, lCaps
    PASS    lCaps

    mov     rcx, r13
    lea     rdx, metrics
    mov     r8d, 32
    ABI     GenesisConvGetMetrics
    test    eax, eax
    CHECK   z, lMetrics
    cmp     DWORD PTR metrics, 9
    CHECK   e, lMetrics
    PASS    lMetrics

    mov     rcx, r13
    ABI     GenesisConvCancel
    cmp     eax, 1
    CHECK   e, lCancel
    mov     rcx, r13
    lea     rdx, q1
    mov     r8d, q1N - 1
    ABI     GenesisConvSubmit
    cmp     eax, 6
    CHECK   e, lCancel
    PASS    lCancel

    mov     rcx, r13
    ABI     GenesisConvSessionDestroy
    cmp     eax, 1
    CHECK   e, lDestroy
    mov     rcx, r13
    ABI     GenesisConvSessionDestroy
    test    eax, eax
    CHECK   z, lDestroy
    PASS    lDestroy

    mov     rcx, rbx
    lea     rdx, pGcd
    ABI     Genesis_LearnSource
    test    eax, eax
    CHECK   z, lSource
    cmp     DWORD PTR [rbx].GENESIS_CTX.prov_count, 3
    CHECK   e, lSource
    cmp     [rbx].GENESIS_CTX.concept_count, r12d
    CHECK   e, lSource
    PASS    lSource

    mov     rcx, rbx
    ABI     Genesis_Destroy
    cmp     QWORD PTR [rbx].GENESIS_CTX.pConcepts, 0
    CHECK   e, lCtxFree
    mov     rcx, rbx
    ABI     Genesis_Destroy
    PASS    lCtxFree

    mov     rcx, hVeh
    call    RemoveVectoredExceptionHandler
    lea     rcx, szDone
    call    Emit
    xor     ecx, ecx
    call    ExitProcess
mainCRTStartup ENDP

END
