; gcf_consolidate.asm - DS012/DS013 consolidation
; Pure x64 MASM | Zero-CRT | Kernel32 only

INCLUDE genesis_gcf.inc
OPTION CASEMAP:NONE


.CODE

; GCF_ConsolidateMemory(pState) -> concepts consolidated
GCF_ENTER GCF_ConsolidateMemory
mov     r13, [rbx].GCF_STATE.pNoveltyTable
    mov     ecx, [rbx].GCF_STATE.novelty_count
    xor     eax, eax
cm_loop:
    test    ecx, ecx
    jz      cm_end
    test    DWORD PTR [r13].GCF_NOVELTY_REC.novelty_flags, GCF_FLAG_NOVEL_CONCEPT
    jz      cm_next
    and     DWORD PTR [r13].GCF_NOVELTY_REC.novelty_flags, NOT GCF_FLAG_NOVEL_CONCEPT
    inc     eax
cm_next:
    add     r13, SIZEOF GCF_NOVELTY_REC
    dec     ecx
    jmp     cm_loop
cm_end:
    inc     QWORD PTR [rbx].GCF_STATE.generation
GCF_LEAVE GCF_ConsolidateMemory

; GCF_EliminateRedundancy(pState) -> duplicate hypotheses removed
GCF_ENTER GCF_EliminateRedundancy
xor     r15d, r15d
    xor     r13d, r13d
er_i:
    cmp     r13d, [rbx].GCF_STATE.hypothesis_count
    jae     er_end
    imul    rsi, r13, SIZEOF GCF_HYPOTHESIS_REC
    add     rsi, [rbx].GCF_STATE.pHypothesisTable
    lea     r14d, [r13d + 1]
er_j:
    cmp     r14d, [rbx].GCF_STATE.hypothesis_count
    jae     er_ni
    imul    rdi, r14, SIZEOF GCF_HYPOTHESIS_REC
    add     rdi, [rbx].GCF_STATE.pHypothesisTable
    mov     rax, QWORD PTR [rsi].GCF_HYPOTHESIS_REC.subject_id
    cmp     rax, QWORD PTR [rdi].GCF_HYPOTHESIS_REC.subject_id
    jne     er_nj
    mov     eax, [rsi].GCF_HYPOTHESIS_REC.object_id
    cmp     eax, [rdi].GCF_HYPOTHESIS_REC.object_id
    jne     er_nj
    dec     DWORD PTR [rbx].GCF_STATE.hypothesis_count
    mov     eax, [rbx].GCF_STATE.hypothesis_count
    imul    rdx, rax, SIZEOF GCF_HYPOTHESIS_REC
    add     rdx, [rbx].GCF_STATE.pHypothesisTable
    mov     r12, rsi
    mov     rsi, rdx
    mov     ecx, SIZEOF GCF_HYPOTHESIS_REC
    rep     movsb
    mov     rsi, r12
    sub     rdi, SIZEOF GCF_HYPOTHESIS_REC
    mov     [rdi].GCF_HYPOTHESIS_REC.hypothesis_id, r14d
    inc     r15d
    jmp     er_j
er_nj:
    inc     r14d
    jmp     er_j
er_ni:
    inc     r13d
    jmp     er_i
er_end:
    mov     eax, r15d
GCF_LEAVE GCF_EliminateRedundancy

END
