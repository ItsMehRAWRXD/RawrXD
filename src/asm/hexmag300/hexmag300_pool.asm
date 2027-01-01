; =============================================================================
; hexmag300_pool.asm — shared worker pool (max 8 slots). No process spawn.
; Activated experts are executed sequentially through reusable pool slots.
; =============================================================================

INCLUDE hexmag300.inc

PUBLIC HexMag300_PoolRun
PUBLIC HexMag300_PoolMax

EXTERN g_hm3:BYTE
EXTERN HexMag300_ExecuteExpert:PROC

.CODE

HexMag300_PoolMax PROC
    mov     eax, HM3_POOL_MAX
    ret
HexMag300_PoolMax ENDP

HexMag300_PoolRun PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    sub     rsp, 20h
    .allocstack 20h
    .endprolog
    lea     rbx, g_hm3
    cmp     DWORD PTR [rbx].HM3_STATE.initialized, 1
    jne     pr_ni
    mov     DWORD PTR [rbx].HM3_STATE.pool_slots_used, 0
    xor     esi, esi                    ; activated index
    xor     edi, edi                    ; executed
pr_batch:
    cmp     esi, DWORD PTR [rbx].HM3_STATE.activated
    jae     pr_done_ok
    ; fill up to POOL_MAX slots
    xor     ecx, ecx
pr_fill:
    cmp     ecx, HM3_POOL_MAX
    jae     pr_exec
    cmp     esi, DWORD PTR [rbx].HM3_STATE.activated
    jae     pr_exec
    mov     eax, DWORD PTR [rbx].HM3_STATE.activated_ids[rsi*4]
    mov     DWORD PTR [rbx].HM3_STATE.pool_ids[rcx*4], eax
    inc     esi
    inc     ecx
    jmp     pr_fill
pr_exec:
    mov     DWORD PTR [rbx].HM3_STATE.pool_slots_used, ecx
    xor     r8d, r8d
pr_slot:
    cmp     r8d, DWORD PTR [rbx].HM3_STATE.pool_slots_used
    jae     pr_batch
    mov     ecx, DWORD PTR [rbx].HM3_STATE.pool_ids[r8*4]
    push    r8
    call    HexMag300_ExecuteExpert
    pop     r8
    inc     edi
    inc     r8d
    jmp     pr_slot
pr_done_ok:
    add     DWORD PTR [rbx].HM3_STATE.pool_runs, edi
    xor     eax, eax
    jmp     pr_out
pr_ni:
    mov     eax, HM3_ERR_NOT_INIT
pr_out:
    add     rsp, 20h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
HexMag300_PoolRun ENDP

END
