; gcf_dispatch.asm - DS019 dispatch loop
; Pure x64 MASM | Zero-CRT | Kernel32 only

INCLUDE genesis_gcf.inc
OPTION CASEMAP:NONE


.CODE

; GCF_DispatchLoop(pState, max_iterations) -> iterations executed
GCF_ENTER GCF_DispatchLoop
GCF_CORE GCF_DispatchLoop, r13
    xor     r14d, r14d
dl_loop:
    cmp     r14d, esi
    jae     dl_end
    mov     rcx, rbx
    call    GCF_BudgetEnforce
    test    eax, eax
    jnz     dl_end
    mov     rcx, rbx
    call    GCF_SelectNextSource
    cmp     eax, GCF_FAIL
    je      dl_end
    mov     r15d, eax
    imul    rdi, r15, SIZEOF GCF_SRC_REC
    add     rdi, [rbx].GCF_STATE.pSrcTable
    mov     edx, [rdi].GCF_SRC_REC.path_lex_offset
    add     rdx, [rbx].GCF_STATE.pLexicon
    mov     r8d, [rdi].GCF_SRC_REC.path_lex_len
    mov     rcx, rbx
    call    GCF_ExtractConcepts
    mov     rcx, rbx
    mov     edx, r15d
    call    GCF_StreamClose
    mov     rcx, rbx
    call    GCF_ConsolidateMemory
    inc     r14d
    jmp     dl_loop
dl_end:
    mov     eax, r14d
GCF_LEAVE GCF_DispatchLoop

END
