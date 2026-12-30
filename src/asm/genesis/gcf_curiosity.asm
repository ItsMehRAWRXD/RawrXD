; gcf_curiosity.asm - DS006 curiosity-driven source selection
; Pure x64 MASM | Zero-CRT | Kernel32 only

INCLUDE genesis_gcf.inc
OPTION CASEMAP:NONE

EXTERNDEF GCF_NextWord:PROC
EXTERNDEF GenesisDictLookup:PROC

.CODE

; GCF_CuriosityScore(pState, source_id) -> curiosity_q16
GCF_ENTER GCF_CuriosityScore
GCF_REC GCF_CuriosityScore, r13, esi, pSrcTable, source_count, GCF_SRC_REC
    GCF_CORE GCF_CuriosityScore, r14
    mov     edi, [r13].GCF_SRC_REC.path_lex_offset
    add     rdi, [rbx].GCF_STATE.pLexicon
    xor     r12d, r12d
    xor     r15d, r15d
    mov     DWORD PTR [rsp + GCF_SCRATCH], 0
cs_loop:
    mov     rcx, rdi
    mov     edx, [r13].GCF_SRC_REC.path_lex_len
    mov     r8d, r12d
    call    GCF_NextWord
    cmp     eax, edx
    je      cs_end
    mov     r12d, edx
    mov     r8d, edx
    sub     r8d, eax
    lea     rdx, [rdi + rax]
    mov     rcx, r14
    call    GenesisDictLookup
    inc     DWORD PTR [rsp + GCF_SCRATCH]
    cmp     rax, -1
    jne     cs_known
    add     r15d, GCF_Q_FULL
    jmp     cs_loop
cs_known:
    mov     rcx, rbx
    mov     edx, eax
    call    GCF_NoveltyScore
    add     r15d, eax
    jmp     cs_loop
cs_end:
    xor     eax, eax
    mov     ecx, DWORD PTR [rsp + GCF_SCRATCH]
    test    ecx, ecx
    jz      cs_store
    mov     eax, r15d
    xor     edx, edx
    div     ecx
cs_store:
    mov     [r13].GCF_SRC_REC.novelty_score, eax
    movzx   ecx, WORD PTR [r13].GCF_SRC_REC.reliability_q16
    imul    eax, ecx
    shr     eax, 16
    mov     [r13].GCF_SRC_REC.curiosity_score, eax
GCF_LEAVE GCF_CuriosityScore

; GCF_SelectNextSource(pState) -> most curious open source, or -1
GCF_ENTER GCF_SelectNextSource
mov     r14d, -1
    mov     r15d, -1
    xor     r13d, r13d
sn_loop:
    cmp     r13d, [rbx].GCF_STATE.source_count
    jae     sn_end
    mov     rcx, rbx
    mov     edx, r13d
    call    GCF_StreamRead
    cmp     eax, 1
    jne     sn_next
    mov     rcx, rbx
    mov     edx, r13d
    call    GCF_CuriosityScore
    cmp     eax, GCF_FAIL
    je      GCF_SelectNextSource_fail
    cmp     eax, r15d
    jle     sn_next
    mov     r15d, eax
    mov     r14d, r13d
sn_next:
    inc     r13d
    jmp     sn_loop
sn_end:
    mov     eax, r14d
GCF_LEAVE GCF_SelectNextSource

END
