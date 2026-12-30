; ==============================================================================
; genesis_conv.asm - Native Conversational ABI for Genesis
; Pure MASM x64 | Zero-CRT | Kernel32 Only | Windows x64 ABI
;
; The caller owns the session header and binds a GENESIS_CTX at offset 48h.
; Answers are synthesized only from typed relations stored in that context.
; ==============================================================================

INCLUDE genesis_g19.inc

EXTERNDEF GenesisNextToken:PROC
EXTERNDEF GenesisKeywordTag:PROC
EXTERNDEF GenesisFindConcept:PROC
EXTERNDEF GetTickCount64:PROC

CONV_OK             EQU 0
CONV_ERR_ARGS       EQU 1
CONV_ERR_OOM        EQU 2
CONV_ERR_CAPACITY   EQU 3
CONV_ERR_STATE      EQU 4
CONV_ERR_NOT_READY  EQU 5
CONV_ERR_CANCELLED  EQU 6

FLASH_MODE_MAX      EQU 5
CONV_MAGIC          EQU 434F4E56h
CONV_VERSION        EQU 1
MAX_TURNS           EQU 16
TURN_ENTRY_SIZE     EQU 64
MAX_INPUT_BYTES     EQU 1024
MAX_RESPONSE_BYTES  EQU 4096
TAG_STOP            EQU 0FFh
MAX_NODES           EQU 64

CAP_CONVERSATION    EQU 01h
CAP_FLASH_MODES     EQU 02h
CAP_REASONING       EQU 04h
CAP_SYNTHESIS       EQU 08h
CAP_STREAMING       EQU 20h
CAP_CANCELLATION    EQU 40h

SESSION STRUCT 8
    magic           DD ?
    version         DD ?
    hStdOut         DQ ?
    flash_mode      DD ?
    turn_count      DD ?
    ring_head       DD ?
    ring_tail       DD ?
    pTurnRing       DQ ?
    pInputBuf       DQ ?
    input_len       DD ?
    pResponseBuf    DQ ?
    response_cap    DD ?
    response_len    DD ?
    pCtx            DQ ?
    pRamfPath       DQ ?
    generation      DQ ?
    cancelled       DD ?
    reserved        DD ?
SESSION ENDS
.ERRNZ (SIZEOF SESSION) - 68h

OFF_INPUT   EQU MAX_TURNS * TURN_ENTRY_SIZE
OFF_RESP    EQU OFF_INPUT + MAX_INPUT_BYTES
OFF_NODES   EQU OFF_RESP + MAX_RESPONSE_BYTES
OFF_DEPTH   EQU OFF_NODES + MAX_NODES * 4
BLOCK_SIZE  EQU OFF_DEPTH + MAX_NODES * 4

ENTERF MACRO bytes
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
    sub     rsp, bytes
    .ALLOCSTACK bytes
    .ENDPROLOG
ENDM

LEAVEF MACRO bytes
    add     rsp, bytes
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
ENDM

.DATA
g_ConvLastError DD 0

.CONST
szAbstain   DB "I don't know.", 0
szSep       DB ", ", 0
szEnd       DB ".", 0
szIsA       DB " is ", 0
szHasPart   DB " has ", 0
szCauses    DB " causes ", 0
szRequires  DB " requires ", 0
szDefines   DB " defines ", 0
szCalls     DB " calls ", 0
szRefs      DB " belongs to ", 0
szContra    DB " is not ", 0
ColorWords  DB "red", 0, "orange", 0, "yellow", 0, "green", 0, "blue", 0, "purple", 0
            DB "violet", 0, "pink", 0, "brown", 0, "black", 0, "white", 0, "gray", 0
            DB "grey", 0, "gold", 0, "silver", 0, "cyan", 0, "magenta", 0, "teal", 0, 0
ColorAsk    DB "color", 0, "colour", 0, 0
ALIGN 8
RelNames    DQ 0, 0, szIsA, szHasPart, szCauses, szRequires, szDefines, szCalls, szRefs, szContra

.CODE

; ValidateSession: RCX = pSession -> EAX = 1/0. Clobbers only RAX.
ValidateSession PROC
    xor     eax, eax
    test    rcx, rcx
    jz      vs_ret
    cmp     DWORD PTR [rcx].SESSION.magic, CONV_MAGIC
    jne     vs_ret
    cmp     DWORD PTR [rcx].SESSION.version, CONV_VERSION
    jne     vs_ret
    mov     eax, 1
vs_ret:
    ret
ValidateSession ENDP

; GenesisConvSessionCreate: RCX = pBuf, RDX = bufSize -> RAX = pSession or 0
PUBLIC GenesisConvSessionCreate
GenesisConvSessionCreate PROC FRAME
    ENTERF  20h
    mov     rbx, rcx
    test    rbx, rbx
    jz      sc_args
    cmp     rdx, SIZEOF SESSION
    jb      sc_args
    mov     rdi, rbx
    xor     eax, eax
    mov     ecx, SIZEOF SESSION
    cld
    rep     stosb

    xor     ecx, ecx
    mov     edx, BLOCK_SIZE
    mov     r8d, MEM_RESERVE or MEM_COMMIT
    mov     r9d, PAGE_READWRITE
    call    VirtualAlloc
    test    rax, rax
    jz      sc_oom
    mov     [rbx].SESSION.pTurnRing, rax
    lea     rcx, [rax + OFF_INPUT]
    mov     [rbx].SESSION.pInputBuf, rcx
    lea     rcx, [rax + OFF_RESP]
    mov     [rbx].SESSION.pResponseBuf, rcx
    mov     DWORD PTR [rbx].SESSION.response_cap, MAX_RESPONSE_BYTES

    mov     ecx, STD_OUTPUT_HANDLE
    call    GetStdHandle
    mov     [rbx].SESSION.hStdOut, rax
    mov     DWORD PTR [rbx].SESSION.magic, CONV_MAGIC
    mov     DWORD PTR [rbx].SESSION.version, CONV_VERSION
    mov     QWORD PTR [rbx].SESSION.generation, 1
    mov     DWORD PTR g_ConvLastError, 0
    mov     rax, rbx
    jmp     sc_ret
sc_args:
    mov     DWORD PTR g_ConvLastError, 87
    jmp     sc_fail
sc_oom:
    call    GetLastError
    mov     g_ConvLastError, eax
sc_fail:
    xor     eax, eax
sc_ret:
    LEAVEF  20h
GenesisConvSessionCreate ENDP

PUBLIC GetConvLastError
GetConvLastError PROC
    mov     eax, g_ConvLastError
    ret
GetConvLastError ENDP

; GenesisConvSessionDestroy: RCX = pSession -> RAX = 1 OK, 0 invalid
PUBLIC GenesisConvSessionDestroy
GenesisConvSessionDestroy PROC FRAME
    ENTERF  20h
    mov     rbx, rcx
    call    ValidateSession
    test    eax, eax
    jz      sd_ret
    mov     rsi, [rbx].SESSION.pTurnRing
    mov     rdi, rbx
    xor     eax, eax
    mov     ecx, SIZEOF SESSION
    cld
    rep     stosb
    mov     rcx, rsi
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
    mov     eax, 1
sd_ret:
    LEAVEF  20h
GenesisConvSessionDestroy ENDP

; GenesisConvSetFlashMode: RCX = pSession, EDX = mode (0..5) -> EAX = 1/0
PUBLIC GenesisConvSetFlashMode
GenesisConvSetFlashMode PROC
    sub     rsp, 28h
    call    ValidateSession
    add     rsp, 28h
    test    eax, eax
    jz      sf_ret
    xor     eax, eax
    cmp     edx, FLASH_MODE_MAX
    ja      sf_ret
    mov     [rcx].SESSION.flash_mode, edx
    mov     eax, 1
sf_ret:
    ret
GenesisConvSetFlashMode ENDP

; GenesisConvGetFlashMode: RCX = pSession -> EAX = mode or -1
PUBLIC GenesisConvGetFlashMode
GenesisConvGetFlashMode PROC
    sub     rsp, 28h
    call    ValidateSession
    add     rsp, 28h
    test    eax, eax
    jz      gf_bad
    mov     eax, [rcx].SESSION.flash_mode
    ret
gf_bad:
    mov     eax, -1
    ret
GenesisConvGetFlashMode ENDP

; AppendBytes: RBX = pSession, RDX = src, R8D = len. Truncates at capacity.
; Clobbers RAX, RCX, R9, R10.
AppendBytes PROC
    mov     r9, [rbx].SESSION.pResponseBuf
    mov     ecx, [rbx].SESSION.response_len
    xor     r10d, r10d
ab_loop:
    cmp     r10d, r8d
    jae     ab_done
    cmp     ecx, MAX_RESPONSE_BYTES - 1
    jae     ab_done
    movzx   eax, BYTE PTR [rdx + r10]
    mov     BYTE PTR [r9 + rcx], al
    inc     ecx
    inc     r10d
    jmp     ab_loop
ab_done:
    mov     BYTE PTR [r9 + rcx], 0
    mov     [rbx].SESSION.response_len, ecx
    ret
AppendBytes ENDP

; AppendStr: RBX = pSession, RDX = NUL-terminated string
AppendStr PROC
    xor     r8d, r8d
as_len:
    cmp     BYTE PTR [rdx + r8], 0
    je      AppendBytes
    inc     r8d
    jmp     as_len
AppendStr ENDP

; AppendConcept: RBX = pSession, R12 = pCtx, ECX = concept id
AppendConcept PROC
    mov     ecx, ecx
    shl     rcx, 5
    add     rcx, [r12].GENESIS_CTX.pConcepts
    movzx   r8d, WORD PTR [rcx].CONCEPT_REC.lex_len
    mov     edx, [rcx].CONCEPT_REC.lex_offset
    lea     rax, [rdx + r8]
    mov     r9d, [r12].GENESIS_CTX.lexicon_used
    cmp     rax, r9
    ja      ac_ret
    add     rdx, [r12].GENESIS_CTX.pLexicon
    jmp     AppendBytes
ac_ret:
    ret
AppendConcept ENDP

; AddNode: R13 = block, R14D = count, ECX = id, EDX = depth
; Appends when absent. -> EAX = 1 if added. Updates R14D.
AddNode PROC
    xor     eax, eax
an_scan:
    cmp     eax, r14d
    jae     an_add
    cmp     DWORD PTR [r13 + OFF_NODES + rax*4], ecx
    je      an_no
    inc     eax
    jmp     an_scan
an_add:
    cmp     r14d, MAX_NODES
    jae     an_no
    mov     DWORD PTR [r13 + OFF_NODES + r14*4], ecx
    mov     DWORD PTR [r13 + OFF_DEPTH + r14*4], edx
    inc     r14d
    mov     eax, 1
    ret
an_no:
    xor     eax, eax
    ret
AddNode ENDP

; InList: RCX = word, R8D = length, RDX = NUL-separated list ending in NUL
; -> EAX = 1 if present. Clobbers RAX, RDX, R9, R10.
InList PROC
il_next:
    cmp     BYTE PTR [rdx], 0
    je      il_no
    xor     r9d, r9d
il_cmp:
    cmp     r9d, r8d
    jae     il_end
    movzx   eax, BYTE PTR [rdx + r9]
    cmp     al, BYTE PTR [rcx + r9]
    jne     il_skip
    inc     r9d
    jmp     il_cmp
il_end:
    cmp     BYTE PTR [rdx + r9], 0
    jne     il_skip
    mov     eax, 1
    ret
il_skip:
    inc     rdx
    cmp     BYTE PTR [rdx], 0
    jne     il_skip
    inc     rdx
    jmp     il_next
il_no:
    xor     eax, eax
    ret
InList ENDP

; GenesisConvSubmit: RCX = pSession, RDX = pInputW, R8D = inputLenW -> EAX = status
PUBLIC GenesisConvSubmit
GenesisConvSubmit PROC FRAME
    ENTERF  0A0h
    ; [rsp+20h] cursor, [rsp+28h] filter, [rsp+2Ch] roots, [rsp+30h] grounded
    ; [rsp+34h] max depth, [rsp+40h] token
    mov     rbx, rcx
    mov     rsi, rdx
    mov     edi, r8d
    call    ValidateSession
    test    eax, eax
    jz      sb_args
    test    rsi, rsi
    jz      sb_args
    test    edi, edi
    jz      sb_args
    cmp     edi, MAX_INPUT_BYTES
    jae     sb_cap
    cmp     DWORD PTR [rbx].SESSION.cancelled, 0
    jne     sb_cancel
    mov     r12, [rbx].SESSION.pCtx
    test    r12, r12
    jz      sb_notready
    mov     r13, [rbx].SESSION.pTurnRing

    ; Validate the bound graph before reading it.
    cmp     QWORD PTR [r12].GENESIS_CTX.pConcepts, 0
    je      sb_notready
    cmp     QWORD PTR [r12].GENESIS_CTX.pLexicon, 0
    je      sb_notready
    cmp     QWORD PTR [r12].GENESIS_CTX.pRowPtr, 0
    je      sb_notready
    cmp     QWORD PTR [r12].GENESIS_CTX.pEdges, 0
    je      sb_notready
    mov     eax, [r12].GENESIS_CTX.concept_count
    cmp     eax, [r12].GENESIS_CTX.cap_concepts
    ja      sb_state
    mov     eax, [r12].GENESIS_CTX.lexicon_used
    cmp     eax, [r12].GENESIS_CTX.cap_lexicon
    ja      sb_state
    cmp     DWORD PTR [r12].GENESIS_CTX.csr_dirty, 0
    je      sb_graph
    mov     rcx, r12
    call    Genesis_CompactCsr
    test    eax, eax
    jnz     sb_state
sb_graph:
    mov     eax, [r12].GENESIS_CTX.edge_count
    cmp     eax, [r12].GENESIS_CTX.cap_edges
    ja      sb_state

    xor     ecx, ecx
sb_narrow:
    cmp     ecx, edi
    jae     sb_narrowed
    movzx   eax, WORD PTR [rsi + rcx*2]
    test    eax, eax
    jz      sb_narrowed
    cmp     eax, 7Fh
    jbe     sb_put
    mov     eax, ' '
sb_put:
    mov     BYTE PTR [r13 + OFF_INPUT + rcx], al
    inc     ecx
    jmp     sb_narrow
sb_narrowed:
    mov     [rbx].SESSION.input_len, ecx
    mov     DWORD PTR [rbx].SESSION.response_len, 0
    mov     BYTE PTR [r13 + OFF_RESP], 0

    mov     QWORD PTR [rsp + 20h], 0
    mov     DWORD PTR [rsp + 28h], REL_NONE
    mov     DWORD PTR [rsp + 30h], 0
    mov     DWORD PTR [rsp + 84h], 0
    mov     eax, [rbx].SESSION.flash_mode
    inc     eax
    mov     DWORD PTR [rsp + 34h], eax
    xor     r14d, r14d

sb_tok:
    lea     rcx, [r13 + OFF_INPUT]
    mov     edx, [rbx].SESSION.input_len
    lea     r8, [rsp + 20h]
    lea     r9, [rsp + 40h]
    call    GenesisNextToken
    test    eax, eax
    jz      sb_parsed
    js      sb_tok
    mov     r15d, eax
    lea     rcx, [rsp + 40h]
    call    GenesisKeywordTag
    cmp     eax, TAG_STOP
    je      sb_tok
    cmp     eax, REL_IS_A
    je      sb_tok
    test    eax, eax
    jz      sb_word
    mov     DWORD PTR [rsp + 28h], eax
    jmp     sb_tok
sb_word:
    lea     rcx, [rsp + 40h]
    mov     r8d, r15d
    lea     rdx, ColorAsk
    call    InList
    test    eax, eax
    jz      sb_lookup
    mov     DWORD PTR [rsp + 84h], 1
    jmp     sb_tok
sb_lookup:
    mov     rcx, r12
    lea     rdx, [rsp + 40h]
    mov     r8d, r15d
    call    GenesisFindConcept
    cmp     eax, -1
    je      sb_abstain
    mov     ecx, eax
    xor     edx, edx
    call    AddNode
    jmp     sb_tok

sb_parsed:
    test    r14d, r14d
    jz      sb_abstain
    mov     DWORD PTR [rsp + 2Ch], r14d
    cmp     DWORD PTR [rsp + 84h], 0
    jne     sb_color

    ; Breadth-first expansion over typed relations.
    xor     r15d, r15d
sb_expand:
    cmp     r15d, r14d
    jae     sb_expanded
    mov     eax, DWORD PTR [r13 + OFF_DEPTH + r15*4]
    cmp     eax, DWORD PTR [rsp + 34h]
    jae     sb_nextnode
    mov     eax, DWORD PTR [r13 + OFF_NODES + r15*4]
    mov     rcx, [r12].GENESIS_CTX.pRowPtr
    mov     esi, DWORD PTR [rcx + rax*4]
    mov     edi, DWORD PTR [rcx + rax*4 + 4]
    cmp     esi, edi
    ja      sb_state
    cmp     edi, [r12].GENESIS_CTX.edge_count
    ja      sb_state
sb_edge:
    cmp     esi, edi
    jae     sb_nextnode
    imul    r8, rsi, SIZEOF CSR_EDGE
    add     r8, [r12].GENESIS_CTX.pEdges
    inc     esi
    movzx   eax, WORD PTR [r8].CSR_EDGE.rel_type
    cmp     eax, REL_IS_A
    jb      sb_edge
    cmp     eax, REL_CONTRADICTS
    ja      sb_edge
    mov     ecx, DWORD PTR [rsp + 28h]
    test    ecx, ecx
    jz      sb_follow
    cmp     eax, ecx
    jne     sb_edge
sb_follow:
    mov     ecx, [r8].CSR_EDGE.dst_concept_id
    cmp     ecx, [r12].GENESIS_CTX.concept_count
    jae     sb_state
    mov     DWORD PTR [rsp + 30h], 1
    mov     edx, DWORD PTR [r13 + OFF_DEPTH + r15*4]
    inc     edx
    call    AddNode
    jmp     sb_edge
sb_nextnode:
    inc     r15d
    jmp     sb_expand

sb_expanded:
    cmp     DWORD PTR [rsp + 30h], 0
    je      sb_abstain

    ; Render each expanded node's direct relations as a clause.
    xor     r15d, r15d
sb_render:
    cmp     r15d, r14d
    jae     sb_record
    mov     eax, DWORD PTR [r13 + OFF_DEPTH + r15*4]
    cmp     eax, DWORD PTR [rsp + 34h]
    jae     sb_rnext
    mov     eax, DWORD PTR [r13 + OFF_NODES + r15*4]
    mov     rcx, [r12].GENESIS_CTX.pRowPtr
    mov     esi, DWORD PTR [rcx + rax*4]
    mov     edi, DWORD PTR [rcx + rax*4 + 4]
    mov     DWORD PTR [rsp + 38h], 0
sb_redge:
    cmp     esi, edi
    jae     sb_rclose
    imul    rax, rsi, SIZEOF CSR_EDGE
    add     rax, [r12].GENESIS_CTX.pEdges
    inc     esi
    movzx   ecx, WORD PTR [rax].CSR_EDGE.rel_type
    cmp     ecx, REL_IS_A
    jb      sb_redge
    cmp     ecx, REL_CONTRADICTS
    ja      sb_redge
    mov     edx, DWORD PTR [rsp + 28h]
    test    edx, edx
    jz      sb_remit
    cmp     ecx, edx
    jne     sb_redge
sb_remit:
    mov     edx, [rax].CSR_EDGE.dst_concept_id
    mov     DWORD PTR [rsp + 3Ch], edx
    mov     DWORD PTR [rsp + 80h], ecx
    cmp     ecx, DWORD PTR [rsp + 38h]
    jne     sb_rnew
    lea     rdx, szSep
    call    AppendStr
    jmp     sb_robj
sb_rnew:
    cmp     DWORD PTR [rsp + 38h], 0
    je      sb_rhead
    lea     rdx, szEnd
    call    AppendStr
sb_rhead:
    cmp     DWORD PTR [rbx].SESSION.response_len, 0
    je      sb_rsubj
    lea     rdx, szSep + 1
    call    AppendStr
sb_rsubj:
    mov     ecx, DWORD PTR [r13 + OFF_NODES + r15*4]
    call    AppendConcept
    mov     ecx, DWORD PTR [rsp + 80h]
    mov     DWORD PTR [rsp + 38h], ecx
    lea     rdx, RelNames
    mov     rdx, QWORD PTR [rdx + rcx*8]
    call    AppendStr
sb_robj:
    mov     ecx, DWORD PTR [rsp + 3Ch]
    call    AppendConcept
    jmp     sb_redge
sb_rclose:
    cmp     DWORD PTR [rsp + 38h], 0
    je      sb_rnext
    lea     rdx, szEnd
    call    AppendStr
sb_rnext:
    inc     r15d
    jmp     sb_render

; Color attribute: nearest is-a color, inherited through is-a parents.
sb_color:
    xor     r15d, r15d
sb_cnode:
    cmp     r15d, r14d
    jae     sb_abstain
    mov     eax, DWORD PTR [r13 + OFF_DEPTH + r15*4]
    cmp     eax, DWORD PTR [rsp + 34h]
    jae     sb_cnext
    mov     eax, DWORD PTR [r13 + OFF_NODES + r15*4]
    mov     rcx, [r12].GENESIS_CTX.pRowPtr
    mov     esi, DWORD PTR [rcx + rax*4]
    mov     edi, DWORD PTR [rcx + rax*4 + 4]
    cmp     esi, edi
    ja      sb_state
    cmp     edi, [r12].GENESIS_CTX.edge_count
    ja      sb_state
sb_cedge:
    cmp     esi, edi
    jae     sb_cnext
    imul    rax, rsi, SIZEOF CSR_EDGE
    add     rax, [r12].GENESIS_CTX.pEdges
    inc     esi
    cmp     WORD PTR [rax].CSR_EDGE.rel_type, REL_IS_A
    jne     sb_cedge
    mov     ecx, [rax].CSR_EDGE.dst_concept_id
    cmp     ecx, [r12].GENESIS_CTX.concept_count
    jae     sb_state
    mov     DWORD PTR [rsp + 3Ch], ecx
    shl     rcx, 5
    add     rcx, [r12].GENESIS_CTX.pConcepts
    movzx   r8d, WORD PTR [rcx].CONCEPT_REC.lex_len
    mov     ecx, [rcx].CONCEPT_REC.lex_offset
    lea     rax, [rcx + r8]
    mov     edx, [r12].GENESIS_CTX.lexicon_used
    cmp     rax, rdx
    ja      sb_state
    add     rcx, [r12].GENESIS_CTX.pLexicon
    lea     rdx, ColorWords
    call    InList
    mov     ecx, DWORD PTR [rsp + 3Ch]
    test    eax, eax
    jnz     sb_cfound
    mov     edx, DWORD PTR [r13 + OFF_DEPTH + r15*4]
    inc     edx
    call    AddNode
    jmp     sb_cedge
sb_cnext:
    inc     r15d
    jmp     sb_cnode
sb_cfound:
    mov     DWORD PTR [rsp + 30h], 1
    mov     ecx, DWORD PTR [r13 + OFF_NODES]
    call    AppendConcept
    lea     rdx, szIsA
    call    AppendStr
    mov     ecx, DWORD PTR [rsp + 3Ch]
    call    AppendConcept
    lea     rdx, szEnd
    call    AppendStr
    jmp     sb_record

sb_abstain:
    mov     DWORD PTR [rsp + 30h], 0
    mov     DWORD PTR [rbx].SESSION.response_len, 0
    lea     rdx, szAbstain
    call    AppendStr

sb_record:
    mov     eax, [rbx].SESSION.ring_head
    and     eax, MAX_TURNS - 1
    shl     eax, 6
    lea     rsi, [r13 + rax]
    mov     eax, [rbx].SESSION.turn_count
    inc     eax
    mov     [rbx].SESSION.turn_count, eax
    mov     QWORD PTR [rsi], rax
    mov     eax, [rbx].SESSION.input_len
    mov     DWORD PTR [rsi + 10h], eax
    mov     eax, [rbx].SESSION.response_len
    mov     DWORD PTR [rsi + 20h], eax
    mov     eax, [rbx].SESSION.flash_mode
    mov     DWORD PTR [rsi + 24h], eax
    mov     eax, DWORD PTR [rsp + 30h]
    mov     DWORD PTR [rsi + 28h], eax
    call    GetTickCount64
    mov     QWORD PTR [rsi + 30h], rax
    mov     eax, [rbx].SESSION.ring_head
    inc     eax
    and     eax, MAX_TURNS - 1
    mov     [rbx].SESSION.ring_head, eax
    cmp     DWORD PTR [rbx].SESSION.turn_count, MAX_TURNS
    jbe     sb_gen
    mov     [rbx].SESSION.ring_tail, eax
sb_gen:
    inc     QWORD PTR [rbx].SESSION.generation
    xor     eax, eax
    jmp     sb_ret

sb_args:
    mov     eax, CONV_ERR_ARGS
    jmp     sb_ret
sb_cap:
    mov     eax, CONV_ERR_CAPACITY
    jmp     sb_ret
sb_cancel:
    mov     eax, CONV_ERR_CANCELLED
    jmp     sb_ret
sb_notready:
    mov     eax, CONV_ERR_NOT_READY
    jmp     sb_ret
sb_state:
    mov     DWORD PTR [rbx].SESSION.response_len, 0
    mov     eax, CONV_ERR_STATE
sb_ret:
    LEAVEF  0A0h
GenesisConvSubmit ENDP

; GenesisConvResponseRead: RCX = pSession, RDX = pOut, R8D = outSize -> RAX = bytes
; Fails when the destination cannot hold the whole response and its NUL.
PUBLIC GenesisConvResponseRead
GenesisConvResponseRead PROC FRAME
    ENTERF  20h
    mov     rbx, rcx
    mov     rdi, rdx
    mov     r12d, r8d
    call    ValidateSession
    test    eax, eax
    jz      rr_ret
    xor     eax, eax
    test    rdi, rdi
    jz      rr_ret
    mov     ecx, [rbx].SESSION.response_len
    cmp     ecx, r12d
    jae     rr_ret
    cmp     ecx, MAX_RESPONSE_BYTES
    jae     rr_ret
    mov     eax, ecx
    mov     rsi, [rbx].SESSION.pResponseBuf
    cld
    rep     movsb
    mov     BYTE PTR [rdi], 0
rr_ret:
    LEAVEF  20h
GenesisConvResponseRead ENDP

; GenesisConvResponseStream: RCX = pSession, RDX = pChunk, R8D = size -> RAX = bytes
PUBLIC GenesisConvResponseStream
GenesisConvResponseStream PROC FRAME
    ENTERF  20h
    mov     rbx, rcx
    mov     rdi, rdx
    mov     r12d, r8d
    call    ValidateSession
    test    eax, eax
    jz      rs_ret
    xor     eax, eax
    test    rdi, rdi
    jz      rs_ret
    mov     eax, [rbx].SESSION.response_len
    cmp     eax, r12d
    cmova   eax, r12d
    mov     ecx, eax
    mov     rsi, [rbx].SESSION.pResponseBuf
    cld
    rep     movsb
rs_ret:
    LEAVEF  20h
GenesisConvResponseStream ENDP

; GenesisConvCancel: RCX = pSession -> EAX = 1/0
PUBLIC GenesisConvCancel
GenesisConvCancel PROC
    sub     rsp, 28h
    call    ValidateSession
    add     rsp, 28h
    test    eax, eax
    jz      cc_ret
    mov     DWORD PTR [rcx].SESSION.cancelled, 1
cc_ret:
    ret
GenesisConvCancel ENDP

; GenesisConvGetCapabilities: RCX = pCaps, RDX = size -> EAX = 1/0
PUBLIC GenesisConvGetCapabilities
GenesisConvGetCapabilities PROC
    xor     eax, eax
    test    rcx, rcx
    jz      gc_ret
    cmp     rdx, 24
    jb      gc_ret
    mov     QWORD PTR [rcx], CAP_CONVERSATION or CAP_FLASH_MODES or CAP_REASONING or CAP_SYNTHESIS or CAP_STREAMING or CAP_CANCELLATION
    mov     DWORD PTR [rcx + 8], MAX_TURNS
    mov     DWORD PTR [rcx + 12], MAX_INPUT_BYTES
    mov     DWORD PTR [rcx + 16], MAX_RESPONSE_BYTES
    mov     DWORD PTR [rcx + 20], FLASH_MODE_MAX + 1
    mov     eax, 1
gc_ret:
    ret
GenesisConvGetCapabilities ENDP

; GenesisConvGetMetrics: RCX = pSession, RDX = pOut, R8D = size -> EAX = status
PUBLIC GenesisConvGetMetrics
GenesisConvGetMetrics PROC
    sub     rsp, 28h
    call    ValidateSession
    add     rsp, 28h
    test    eax, eax
    jz      gm_bad
    test    rdx, rdx
    jz      gm_bad
    cmp     r8d, 32
    jb      gm_bad
    mov     eax, [rcx].SESSION.turn_count
    mov     DWORD PTR [rdx], eax
    mov     eax, [rcx].SESSION.flash_mode
    mov     DWORD PTR [rdx + 4], eax
    mov     rax, [rcx].SESSION.generation
    mov     QWORD PTR [rdx + 8], rax
    mov     QWORD PTR [rdx + 16], 0
    mov     QWORD PTR [rdx + 24], 0
    xor     eax, eax
    ret
gm_bad:
    mov     eax, CONV_ERR_ARGS
    ret
GenesisConvGetMetrics ENDP

; ResponseContains: RCX = haystack, RDX = needle -> EAX = 1/0
PUBLIC ResponseContains
ResponseContains PROC
    test    rcx, rcx
    jz      rc_no
    test    rdx, rdx
    jz      rc_no
    cmp     BYTE PTR [rdx], 0
    je      rc_no
rc_outer:
    cmp     BYTE PTR [rcx], 0
    je      rc_no
    xor     r8d, r8d
rc_inner:
    movzx   eax, BYTE PTR [rdx + r8]
    test    eax, eax
    jz      rc_yes
    cmp     al, BYTE PTR [rcx + r8]
    jne     rc_next
    inc     r8d
    jmp     rc_inner
rc_next:
    inc     rcx
    jmp     rc_outer
rc_yes:
    mov     eax, 1
    ret
rc_no:
    xor     eax, eax
    ret
ResponseContains ENDP

END
