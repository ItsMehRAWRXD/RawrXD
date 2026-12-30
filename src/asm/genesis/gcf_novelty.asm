; gcf_novelty.asm - DS002/DS003 novelty and concept extraction
; Pure x64 MASM | Zero-CRT | Kernel32 only

INCLUDE genesis_gcf.inc
OPTION CASEMAP:NONE

EXTERNDEF GenesisDictIntern:PROC
EXTERNDEF GenesisEdgeAdd:PROC

.CODE

; GCF_FindNovelty: RCX = pState, EDX = concept -> RAX = record or 0
PUBLIC GCF_FindNovelty
GCF_FindNovelty PROC
    mov     rax, [rcx].GCF_STATE.pNoveltyTable
    mov     r8d, [rcx].GCF_STATE.novelty_count
fn_loop:
    test    r8d, r8d
    jz      fn_none
    cmp     [rax].GCF_NOVELTY_REC.concept_id, edx
    je      fn_ret
    add     rax, SIZEOF GCF_NOVELTY_REC
    dec     r8d
    jmp     fn_loop
fn_none:
    xor     eax, eax
fn_ret:
    ret
GCF_FindNovelty ENDP

; GCF_NextWord: RCX = text, EDX = len, R8D = cursor -> EAX = start, EDX = end
PUBLIC GCF_NextWord
GCF_NextWord PROC FRAME
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG
nw_skip:
    cmp     r8d, edx
    jae     nw_end
    movzx   eax, BYTE PTR [rcx + r8]
    call    nw_is
    jnz     nw_start
    inc     r8d
    jmp     nw_skip
nw_start:
    mov     r9d, r8d
nw_scan:
    inc     r8d
    cmp     r8d, edx
    jae     nw_done
    movzx   eax, BYTE PTR [rcx + r8]
    call    nw_is
    jnz     nw_scan
nw_done:
    mov     eax, r9d
    mov     edx, r8d
    add     rsp, 28h
    ret
nw_end:
    mov     eax, edx
    add     rsp, 28h
    ret
nw_is:
    or      eax, 20h
    cmp     eax, 'a'
    jb      nw_dig
    cmp     eax, 'z'
    jbe     nw_yes
nw_dig:
    cmp     eax, '0'
    jb      nw_no
    cmp     eax, '9'
    jbe     nw_yes
nw_no:
    xor     r10d, r10d
    ret
nw_yes:
    mov     r10d, 1
    test    r10d, r10d
    ret
GCF_NextWord ENDP

; GCF_NoveltyScore(pState, concept_id) -> novelty_q16
GCF_ENTER GCF_NoveltyScore
mov     rcx, rbx
    mov     edx, esi
    call    GCF_FindNovelty
    test    rax, rax
    jz      ns_new
    movzx   eax, WORD PTR [rax].GCF_NOVELTY_REC.novelty_q16
    jmp     GCF_NoveltyScore_done
ns_new:
    mov     eax, GCF_Q_FULL
GCF_LEAVE GCF_NoveltyScore

; GCF_IsNovel(pState, concept_id) -> 1/0
GCF_ENTER GCF_IsNovel
mov     rcx, rbx
    mov     edx, esi
    call    GCF_NoveltyScore
    cmp     eax, CONF_LOW
    seta    al
    movzx   eax, al
GCF_LEAVE GCF_IsNovel

; GCF_Deduplicate(pState, concept_id) -> 1 if already seen
GCF_ENTER GCF_Deduplicate
mov     rcx, rbx
    mov     edx, esi
    call    GCF_FindNovelty
    test    rax, rax
    setnz   al
    movzx   eax, al
GCF_LEAVE GCF_Deduplicate

; GCF_ExtractConcepts(pState, text, len) -> number of concepts interned
GCF_ENTER GCF_ExtractConcepts
GCF_CORE GCF_ExtractConcepts, r13
    test    rsi, rsi
    jz      GCF_ExtractConcepts_fail
    test    edi, edi
    jz      GCF_ExtractConcepts_fail
    xor     r12d, r12d
    xor     r14d, r14d
    mov     r15d, -1
ec_loop:
    mov     rcx, rsi
    mov     edx, edi
    mov     r8d, r12d
    call    GCF_NextWord
    cmp     eax, edi
    jae     ec_end
    mov     r12d, edx
    mov     rcx, r13
    lea     rdx, [rsi + rax]
    mov     r8d, r12d
    sub     r8d, eax
    call    GenesisDictIntern
    cmp     rax, -1
    je      ec_end
    mov     DWORD PTR [rsp + GCF_SCRATCH], eax
    mov     rcx, rbx
    mov     edx, eax
    call    GCF_FindNovelty
    mov     edx, DWORD PTR [rsp + GCF_SCRATCH]
    test    rax, rax
    jz      ec_new
    movzx   ecx, WORD PTR [rax].GCF_NOVELTY_REC.novelty_q16
    shr     ecx, 1
    mov     WORD PTR [rax].GCF_NOVELTY_REC.novelty_q16, cx
    not     ecx
    mov     WORD PTR [rax].GCF_NOVELTY_REC.redundancy_q16, cx
    jmp     ec_seen
ec_new:
    mov     ecx, [rbx].GCF_STATE.novelty_count
    cmp     ecx, GCF_CAP_NOVELTY
    jae     ec_end
    imul    rax, rcx, SIZEOF GCF_NOVELTY_REC
    add     rax, [rbx].GCF_STATE.pNoveltyTable
    mov     [rax].GCF_NOVELTY_REC.concept_id, edx
    mov     WORD PTR [rax].GCF_NOVELTY_REC.novelty_q16, GCF_Q_FULL
    mov     WORD PTR [rax].GCF_NOVELTY_REC.redundancy_q16, 0
    mov     DWORD PTR [rax].GCF_NOVELTY_REC.association_count, 0
    mov     DWORD PTR [rax].GCF_NOVELTY_REC.novelty_flags, GCF_FLAG_NOVEL_CONCEPT
    inc     DWORD PTR [rbx].GCF_STATE.novelty_count
ec_seen:
    mov     rcx, [rbx].GCF_STATE.generation
    mov     [rax].GCF_NOVELTY_REC.last_seen_gen, rcx
    inc     r14d
    mov     ecx, r15d
    mov     r15d, edx
    cmp     ecx, -1
    je      ec_loop
    cmp     ecx, edx
    je      ec_loop
    mov     r8d, edx
    mov     edx, ecx
    mov     rcx, r13
    mov     r9d, 1
    call    GenesisEdgeAdd
    jmp     ec_loop
ec_end:
    mov     eax, r14d
GCF_LEAVE GCF_ExtractConcepts

END
