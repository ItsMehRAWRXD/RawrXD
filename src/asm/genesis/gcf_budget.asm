; gcf_budget.asm - DS018 storage budget
; Pure x64 MASM | Zero-CRT | Kernel32 only

INCLUDE genesis_gcf.inc
OPTION CASEMAP:NONE


.CODE

; GCF_BudgetRemaining(pState) -> remaining MiB
GCF_ENTER GCF_BudgetRemaining
mov     rcx, [rbx].GCF_STATE.pBudget
    mov     eax, [rcx].GCF_BUDGET_REC.budget_mb
    sub     eax, [rcx].GCF_BUDGET_REC.used_mb
    jae     GCF_BudgetRemaining_done
    xor     eax, eax
GCF_LEAVE GCF_BudgetRemaining

; GCF_BudgetCheck(pState, requested_mb) -> 1 if it fits, else 0
GCF_ENTER GCF_BudgetCheck
mov     rcx, rbx
    call    GCF_BudgetRemaining
    cmp     eax, esi
    setae   al
    movzx   eax, al
GCF_LEAVE GCF_BudgetCheck

; GCF_BudgetEnforce(pState) -> number of MiB reclaimed
GCF_ENTER GCF_BudgetEnforce
mov     rcx, [rbx].GCF_STATE.pBudget
    mov     edx, [rbx].GCF_STATE.lexicon_used
    add     edx, 0FFFFFh
    shr     edx, 20
    cmp     edx, [rcx].GCF_BUDGET_REC.used_mb
    jbe     be_chk
    mov     [rcx].GCF_BUDGET_REC.used_mb, edx
be_chk:
    mov     edx, [rcx].GCF_BUDGET_REC.used_mb
    cmp     edx, [rcx].GCF_BUDGET_REC.peak_mb
    jbe     be_lim
    mov     [rcx].GCF_BUDGET_REC.peak_mb, edx
be_lim:
    xor     eax, eax
    mov     r8d, [rcx].GCF_BUDGET_REC.budget_mb
    cmp     edx, r8d
    jbe     GCF_BudgetEnforce_done
    mov     eax, edx
    sub     eax, r8d
    mov     [rcx].GCF_BUDGET_REC.used_mb, r8d
    add     [rcx].GCF_BUDGET_REC.eviction_count, eax
    or      DWORD PTR [rbx].GCF_STATE.state_flags, GCF_FLAG_BUDGET_EXCEEDED
GCF_LEAVE GCF_BudgetEnforce

END
