; ==============================================================================
; genesis_g1111_rb001.asm — G1111 Reasoning Bridge Differential Test
; Pure MASM x64 | Zero-CRT | Kernel32 Only | Windows x64 ABI
;
; Differential acceptance between Genesis_QueryResponse and GenesisConvSubmit
; against the same learned context.
;
; Test queries: veltrin, novak, aerin, wind, cat (abstention)
; ==============================================================================

INCLUDE genesis_g19.inc

; ------------------------------------------------------------------------------
; Imported Genesis procedures
; ------------------------------------------------------------------------------
EXTERNDEF Genesis_Create:PROC
EXTERNDEF Genesis_Destroy:PROC
EXTERNDEF Genesis_LearnText:PROC
EXTERNDEF Genesis_CompactCsr:PROC
EXTERNDEF Genesis_QueryResponse:PROC
EXTERNDEF GenesisConvSessionCreate:PROC
EXTERNDEF GenesisConvSessionDestroy:PROC
EXTERNDEF GenesisConvSubmit:PROC
EXTERNDEF GenesisConvResponseRead:PROC
EXTERNDEF PrintA:PROC
EXTERNDEF PrintU32:PROC
EXTERNDEF GetStdHandle:PROC
EXTERNDEF ExitProcess:PROC
EXTERNDEF GetProcessHeap:PROC
EXTERNDEF HeapAlloc:PROC
EXTERNDEF HeapFree:PROC
EXTERNDEF VirtualAlloc:PROC
EXTERNDEF VirtualFree:PROC
EXTERNDEF GetLastError:PROC

; ------------------------------------------------------------------------------
; Constants
; ------------------------------------------------------------------------------
STD_OUTPUT_HANDLE       EQU -11
CTX_SIZE                EQU 1000000     ; 1 MB for GENESIS_CTX arenas
SESSION_SIZE            EQU 4096
RESPONSE_SIZE           EQU 8192
QUERY_BUF_SIZE          EQU 256

MEM_COMMIT              EQU 00001000h
MEM_RESERVE             EQU 00002000h
MEM_RELEASE             EQU 00008000h
PAGE_READWRITE          EQU 04h

; Genesis_QueryResponse response descriptor (32 bytes)
QR_BYTES        EQU 32
QR_STRUCT       EQU 0
QR_STATUS       EQU 4
QR_TEXT         EQU 8
QR_CAPACITY     EQU 16
QR_WRITTEN      EQU 20
QR_EVIDENCE     EQU 24
QR_FLAGS        EQU 28
QR_OK           EQU 1
QR_ABSTAIN      EQU 2
QR_INVALID      EQU -1

; ------------------------------------------------------------------------------
; Exported entry point
; ------------------------------------------------------------------------------
PUBLIC mainCRTStartup

.DATA
ALIGN 8
responseBuffer  BYTE RESPONSE_SIZE DUP(0)
queryResponseBuf BYTE QUERY_BUF_SIZE DUP(0)

ALIGN 8
qrDesc          DD QR_BYTES               ; QR_STRUCT
                DD 0                      ; QR_STATUS
                DQ 0                      ; QR_TEXT (set at runtime)
                DD QUERY_BUF_SIZE         ; QR_CAPACITY
                DD 0                      ; QR_WRITTEN
                DD 0                      ; QR_EVIDENCE
                DD 0                      ; QR_FLAGS

szBanner        BYTE "=== G1111-RB001 Genesis Reasoning Bridge Differential ===", 13, 10, 0
szSep           BYTE "------------------------------------------------------------", 13, 10, 0
szQrHeader      BYTE "[QR] Genesis_QueryResponse: ", 0
szConvHeader    BYTE "[CV] GenesisConvSubmit:     ", 0
szStatusOk      BYTE "OK", 0
szStatusAbstain BYTE "ABSTAIN", 0
szStatusInvalid BYTE "INVALID", 0
szStatusOther   BYTE "OTHER", 0
szNewline       BYTE 13, 10, 0
szDone          BYTE "=== G1111-RB001 differential complete ===", 13, 10, 0

; Diagnostics
szCtxPtr        BYTE "  pCtx=0x", 0
szCtxPtrHi      BYTE " hi=0x", 0
szCtxPtrLo      BYTE " lo=0x", 0
szCsrDirty      BYTE " csr_dirty=", 0
szConceptCnt    BYTE " concepts=", 0
szEdgeCnt       BYTE " edges=", 0
szQrRaw         BYTE " raw=0x", 0

szCtxCreate     BYTE "Create CTX...", 0
szLearn         BYTE "Learn corpus...", 0
szSessCreate    BYTE "Create session...", 0
szFailCreate    BYTE "FAIL: Genesis_Create returned 0", 13, 10, 0
szFailLearn     BYTE "FAIL: Genesis_LearnText returned non-zero", 13, 10, 0
szFailSess      BYTE "FAIL: GenesisConvSessionCreate returned 0", 13, 10, 0

; Test queries (UTF-16)
ALIGN 2
qVeltrin        DW 'v','e','l','t','r','i','n',0
qVeltrinLen     EQU (($ - qVeltrin) / 2) - 1

qNovak          DW 'n','o','v','a','k',0
qNovakLen       EQU (($ - qNovak) / 2) - 1

qAerin          DW 'a','e','r','i','n',0
qAerinLen       EQU (($ - qAerin) / 2) - 1

qWind           DW 'w','i','n','d',0
qWindLen        EQU (($ - qWind) / 2) - 1

qCat            DW 'c','a','t',0
qCatLen         EQU (($ - qCat) / 2) - 1

szVeltrinLabel  BYTE "veltrin", 0
szNovakLabel    BYTE "novak", 0
szAerinLabel    BYTE "aerin", 0
szWindLabel     BYTE "wind", 0
szCatLabel      BYTE "cat", 0

wcCorpus        DW 'k','i','l','o','_','c','o','r','p','u','s','.','t','x','t',0

; Query table: pointer, length, label (24 bytes per entry)
ALIGN 8
qTable LABEL QWORD
    DQ OFFSET qVeltrin
    DQ qVeltrinLen
    DQ OFFSET szVeltrinLabel
    DQ OFFSET qNovak
    DQ qNovakLen
    DQ OFFSET szNovakLabel
    DQ OFFSET qAerin
    DQ qAerinLen
    DQ OFFSET szAerinLabel
    DQ OFFSET qWind
    DQ qWindLen
    DQ OFFSET szWindLabel
    DQ OFFSET qCat
    DQ qCatLen
    DQ OFFSET szCatLabel

qTableCount EQU (($ - qTable) / 24)

.CODE

; ------------------------------------------------------------------------------
; PrintLabel — RCX = hStdOut, RDX = label string
; ------------------------------------------------------------------------------
PrintLabel PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    mov     rbx, rcx
    mov     rcx, rbx
    call    PrintA
    add     rsp, 28h
    pop     rbx
    ret
PrintLabel ENDP

; ------------------------------------------------------------------------------
; PrintQrStatus — RCX = hStdOut, EAX = status code
; ------------------------------------------------------------------------------
PrintQrStatus PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    mov     rbx, rcx
    cmp     eax, QR_OK
    je      qrs_ok
    cmp     eax, QR_ABSTAIN
    je      qrs_abstain
    cmp     eax, QR_INVALID
    je      qrs_invalid
    lea     rdx, szStatusOther
    jmp     qrs_print
qrs_ok:
    lea     rdx, szStatusOk
    jmp     qrs_print
qrs_abstain:
    lea     rdx, szStatusAbstain
    jmp     qrs_print
qrs_invalid:
    lea     rdx, szStatusInvalid
qrs_print:
    mov     rcx, rbx
    call    PrintA
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA
    add     rsp, 28h
    pop     rbx
    ret
PrintQrStatus ENDP

; ------------------------------------------------------------------------------
; RunDifferential — RCX = pCtx, RDX = pSession, R8 = hStdOut
;   Runs Genesis_QueryResponse and GenesisConvSubmit for each query,
;   prints both results side by side.
; ------------------------------------------------------------------------------
RunDifferential PROC FRAME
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

    mov     rbx, rdx                    ; rbx = pSession
    mov     rsi, r8                     ; rsi = hStdOut
    mov     r13, rcx                    ; r13 = pCtx

    ; Set QR_TEXT pointer in response descriptor
    lea     rax, queryResponseBuf
    mov     QWORD PTR qrDesc + QR_TEXT, rax

    xor     r12d, r12d                  ; r12d = query index

next_query:
    cmp     r12d, qTableCount
    jae     diff_done

    ; Get query entry
    mov     rax, r12
    imul    rax, 24                     ; 3 entries * 8 bytes each
    lea     r14, qTable
    add     r14, rax                    ; r14 = &qTable[r12]

    mov     rcx, QWORD PTR [r14]        ; query UTF-16 pointer
    mov     rdx, QWORD PTR [r14 + 8]    ; query length
    mov     r15, QWORD PTR [r14 + 16]   ; label pointer

    ; Print separator
    mov     rcx, rsi
    lea     rdx, szSep
    call    PrintA

    ; Print label
    mov     rcx, rsi
    mov     rdx, r15
    call    PrintA
    mov     rcx, rsi
    lea     rdx, szNewline
    call    PrintA

    ; ----------------------------------------------------------
    ; Path 1: Genesis_QueryResponse (direct query)
    ; RCX = pCtx, RDX = UTF-16 query, R8D = length, R9 = &qrDesc
    ; ----------------------------------------------------------
    mov     rcx, r13                    ; pCtx
    mov     rdx, QWORD PTR [r14]        ; query UTF-16
    mov     r8d, DWORD PTR [r14 + 8]    ; query length
    lea     r9, qrDesc                  ; response descriptor
    call    Genesis_QueryResponse

    ; Print QR header and status
    mov     rcx, rsi
    lea     rdx, szQrHeader
    call    PrintA
    mov     rcx, rsi
    call    PrintQrStatus               ; EAX = status from Genesis_QueryResponse

    ; Print raw QR return value (diagnostic)
    mov     rcx, rsi
    lea     rdx, szQrRaw
    call    PrintA
    mov     DWORD PTR [rsp + 20h], eax   ; save QR status (above shadow space)
    mov     ecx, eax                     ; QR return value
    call    PrintU32
    mov     rcx, rsi
    lea     rdx, szNewline
    call    PrintA
    mov     eax, DWORD PTR [rsp + 20h]   ; restore QR status

    ; Print QR response text if OK
    cmp     eax, QR_OK
    jne     qr_no_text
    mov     rcx, rsi
    lea     rdx, queryResponseBuf
    call    PrintA
    mov     rcx, rsi
    lea     rdx, szNewline
    call    PrintA
qr_no_text:

    ; ----------------------------------------------------------
    ; Path 2: GenesisConvSubmit (conversational)
    ; RCX = pSession, RDX = UTF-16 query, R8D = length
    ; ----------------------------------------------------------
    ; Diagnostic: pCtx and context state before conv submit
    mov     rcx, rsi
    lea     rdx, szCtxPtr
    call    PrintA
    mov     rcx, rsi
    lea     rdx, szCtxPtrHi
    call    PrintA
    mov     ecx, r13d                   ; pCtx low 32 bits
    call    PrintU32
    mov     rcx, rsi
    lea     rdx, szCtxPtrLo
    call    PrintA
    mov     rax, r13
    shr     rax, 32
    mov     ecx, eax                    ; pCtx high 32 bits
    call    PrintU32
    mov     rcx, rsi
    lea     rdx, szCsrDirty
    call    PrintA
    mov     ecx, DWORD PTR [r13 + 74h]  ; csr_dirty
    call    PrintU32
    mov     rcx, rsi
    lea     rdx, szConceptCnt
    call    PrintA
    mov     ecx, DWORD PTR [r13 + 60h]  ; concept_count
    call    PrintU32
    mov     rcx, rsi
    lea     rdx, szEdgeCnt
    call    PrintA
    mov     ecx, DWORD PTR [r13 + 64h]  ; edge_count
    call    PrintU32
    mov     rcx, rsi
    lea     rdx, szNewline
    call    PrintA

    mov     QWORD PTR [rbx + 48h], r13    ; Re-assert pCtx in session (GenesisConvSessionCreate zeroes it)
    mov     rcx, rbx                    ; pSession
    mov     rdx, QWORD PTR [r14]        ; query UTF-16
    mov     r8d, DWORD PTR [r14 + 8]    ; query length
    call    GenesisConvSubmit
    test    eax, eax
    jnz     conv_fail

    ; Read response via GenesisConvResponseRead
    mov     rcx, rbx                    ; pSession
    lea     rdx, responseBuffer
    mov     r8d, RESPONSE_SIZE
    call    GenesisConvResponseRead
    test    eax, eax
    jz      conv_fail

    mov     rcx, rsi
    lea     rdx, szConvHeader
    call    PrintA
    mov     rcx, rsi
    lea     rdx, responseBuffer
    call    PrintA
    mov     rcx, rsi
    lea     rdx, szNewline
    call    PrintA
    jmp     query_next

conv_fail:
    mov     rcx, rsi
    lea     rdx, szConvHeader
    call    PrintA
    mov     rcx, rsi
    lea     rdx, szStatusInvalid
    call    PrintA
    mov     rcx, rsi
    lea     rdx, szNewline
    call    PrintA

query_next:
    inc     r12d
    jmp     next_query

diff_done:
    add     rsp, 28h
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
RunDifferential ENDP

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
    push    r14
    .PUSHREG r14
    push    r15
    .PUSHREG r15
    sub     rsp, 40h
    .ALLOCSTACK 40h
    .ENDPROLOG

    xor     r12d, r12d                  ; overall exit code

    ; Get stdout handle
    mov     ecx, STD_OUTPUT_HANDLE
    call    GetStdHandle
    test    rax, rax
    jz      mcs_exit_fail
    mov     rbx, rax                    ; hStdOut (nonvolatile)

    ; Print banner
    mov     rcx, rbx
    lea     rdx, szBanner
    call    PrintA

    ; Allocate CTX memory
    mov     rcx, rbx
    lea     rdx, szCtxCreate
    call    PrintA

    xor     ecx, ecx
    mov     edx, CTX_SIZE
    mov     r8d, MEM_RESERVE or MEM_COMMIT
    mov     r9d, PAGE_READWRITE
    call    VirtualAlloc
    test    rax, rax
    jz      mcs_exit_fail
    mov     r13, rax                    ; pCtx

    ; Genesis_Create(RCX=pCtx)
    mov     QWORD PTR [r13 + 0A8h], rbx   ; pCtx.hStdOut = hStdOut
    mov     rcx, r13
    call    Genesis_Create
    test    eax, eax
    jnz     mcs_fail_ctx_init

    mov     rcx, rbx
    lea     rdx, szLearn
    call    PrintA

    ; Genesis_LearnText(RCX=pCtx, RDX=wcCorpus)
    mov     rcx, r13
    lea     rdx, wcCorpus
    call    Genesis_LearnText
    test    eax, eax
    jnz     mcs_fail_learn

    mov     rcx, r13
    call    Genesis_CompactCsr
    test    eax, eax
    jnz     mcs_fail_learn

    ; Create conversation session
    mov     rcx, rbx
    lea     rdx, szSessCreate
    call    PrintA

    xor     ecx, ecx
    mov     edx, SESSION_SIZE
    mov     r8d, MEM_RESERVE or MEM_COMMIT
    mov     r9d, PAGE_READWRITE
    call    VirtualAlloc
    test    rax, rax
    jz      mcs_exit_fail
    mov     r14, rax                    ; pSession

    mov     rcx, r14
    mov     rdx, SESSION_SIZE
    call    GenesisConvSessionCreate
    test    eax, eax
    jz      mcs_fail_sess_create

    mov     r15, rax                    ; session handle (nonzero = success)

    ; Associate pCtx with session (offset 48h = pCtx)
    mov     QWORD PTR [r15 + 48h], r13

    ; Run differential test
    mov     rcx, r13                    ; pCtx
    mov     rdx, r15                    ; pSession
    mov     r8, rbx                     ; hStdOut
    call    RunDifferential

    ; Print done banner
    mov     rcx, rbx
    lea     rdx, szDone
    call    PrintA

    ; Cleanup
    mov     rcx, r15
    call    GenesisConvSessionDestroy

    mov     rcx, r14
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree

    mov     rcx, r13
    call    Genesis_Destroy

    mov     rcx, r13
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree

    mov     ecx, 0
    call    ExitProcess

; =============================================================================
; Failure paths
; =============================================================================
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
    mov     rcx, r13
    call    Genesis_Destroy
    mov     rcx, r13
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
    jmp     mcs_exit_fail

mcs_fail_sess_create:
    mov     rcx, rbx
    lea     rdx, szFailSess
    call    PrintA
    mov     rcx, r14
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
    mov     rcx, r13
    call    Genesis_Destroy
    mov     rcx, r13
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
    jmp     mcs_exit_fail

mcs_exit_fail:
    mov     ecx, 1
    call    ExitProcess

mainCRTStartup ENDP

END
