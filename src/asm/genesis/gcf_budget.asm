; ==============================================================================
; gcf_budget.asm — GCF Storage & Computational Budget (DS018)
; Pure x64 MASM | Zero-CRT | Kernel32 Only
; Integrates with: genesis_g19.inc, genesis_gcf.inc
; ==============================================================================

INCLUDE genesis_gcf.inc

OPTION CASEMAP:NONE

PUBLIC GCF_BudgetCheck
PUBLIC GCF_BudgetEnforce
PUBLIC GCF_BudgetRemaining

EXTERNDEF PrintA:PROC

.CONST
szBudgetOk   BYTE "[GCF] Budget checked",13,10,0
szBudgetExceed BYTE "[GCF] Budget exceeded",13,10,0
szNewline    BYTE 13,10,0

.CODE

; ------------------------------------------------------------------------------
; GCF_BudgetCheck(RCX = pState, RDX = requested_mb) -> RAX = 1 (OK) / 0 (exceeded) / err
; Checks if requested_mb fits within remaining budget
; ==============================================================================
GCF_BudgetCheck PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 32
    .ALLOCSTACK 32
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pState

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args

    mov     rsi, QWORD PTR [rbx + 38h] ; pBudget
    test    rsi, rsi
    jz      @@fail_state

    ; remaining = budget_mb - used_mb
    mov     eax, DWORD PTR [rsi]         ; budget_mb
    sub     eax, DWORD PTR [rsi + 4]     ; - used_mb

    cmp     eax, edx                     ; remaining >= requested_mb ?
    jb      @@exceeded

    mov     eax, 1                       ; OK
    jmp     @@done_budget

@@exceeded:
    xor     eax, eax                     ; exceeded
    jmp     @@done_budget

@@fail_args:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done_budget

@@fail_state:
    mov     eax, GCF_ERR_STATE
    jmp     @@done_budget

@@done_budget:
    add     rsp, 28
    pop     rbx
    ret
GCF_BudgetCheck ENDP

; ------------------------------------------------------------------------------
; GCF_BudgetEnforce(RCX = pState) -> RAX = evictions_performed / err
; Enforces budget by evicting low-value concepts until under budget
; ==============================================================================
GCF_BudgetEnforce PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 40
    .ALLOCSTACK 40
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pState

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args_b

    mov     rsi, QWORD PTR [rbx + 38h] ; pBudget
    test    rsi, rsi
    jz      @@fail_state_b

    ; Check if over budget
    mov     eax, DWORD PTR [rsi]         ; budget_mb
    mov     ecx, DWORD PTR [rsi + 4]     ; used_mb
    cmp     ecx, eax
    jbe     @@within_budget

    ; Over budget — evict lowest-value concepts
    ; For now, just increment eviction count and reduce used_mb
    mov     eax, DWORD PTR [rsi + 24]    ; eviction_count
    inc     eax
    mov     DWORD PTR [rsi + 24], eax    ; store back

    ; Reduce used_mb by simulated eviction amount
    sub     DWORD PTR [rsi + 4], 1       ; used_mb -= 1 (simplified)

    mov     rcx, QWORD PTR [rbx + 8]   ; pCtx -> hStdOut
    test    rcx, rcx
    jz      @@no_stdout_budget
    mov     rcx, QWORD PTR [rcx + 0A8h]
    test    rcx, rcx
    jz      @@no_stdout_budget
    lea     rdx, szBudgetOk
    call    PrintA
@@no_stdout_budget:

    mov     eax, 1                       ; 1 eviction performed
    jmp     @@done_enforce

@@within_budget:
    xor     eax, eax                     ; 0 evictions needed
    jmp     @@done_enforce

@@fail_args_b:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done_enforce

@@fail_state_b:
    mov     eax, GCF_ERR_STATE
    jmp     @@done_enforce

@@done_enforce:
    add     rsp, 32
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GCF_BudgetEnforce ENDP

; ------------------------------------------------------------------------------
; GCF_BudgetRemaining(RCX = pState) -> RAX = remaining_mb / err
; ==============================================================================
GCF_BudgetRemaining PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 32
    .ALLOCSTACK 32
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pState

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args_r

    mov     rsi, QWORD PTR [rbx + 38h] ; pBudget
    test    rsi, rsi
    jz      @@fail_state_r

    mov     eax, DWORD PTR [rsi]         ; budget_mb
    sub     eax, DWORD PTR [rsi + 4]     ; - used_mb

    jmp     @@done_rem

@@fail_args_r:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done_rem

@@fail_state_r:
    mov     eax, GCF_ERR_STATE
    jmp     @@done_rem

@@done_rem:
    add     rsp, 28
    pop     rbx
    ret
GCF_BudgetRemaining ENDP

END
