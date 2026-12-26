; ============================================================================
; fabric_residency.asm — Generation-Checked Lease API (Native x64 MASM)
; ============================================================================
; Repaired in place:
;   - Removes duplicate g_page_* globals (imports EXTERN from fabric_page_table.asm)
;   - Removes competing I/O acquire path: delegates directly to FabricPageAcquire,
;     FabricPageRelease, and FabricPageEvict (single source of truth!)
;   - Fixes shr r15, 32 length destruction
;   - Fixes Row 9 FabricLeaseEvict RAX-as-pointer crash & generation reset to 0
;   - Fixes FabricLeaseQuery lost rdx output pointer & unsaved rbx
; ============================================================================

OPTION CASEMAP:NONE

INCLUDE fabric_constants.inc
INCLUDE fabric_layout.inc

EXTERN AcquireSRWLockExclusive:PROC
EXTERN ReleaseSRWLockExclusive:PROC
EXTERN FabricPageAcquire:PROC
EXTERN FabricPageRelease:PROC
EXTERN FabricPageEvict:PROC

EXTERN g_page_table_base:QWORD
EXTERN g_page_capacity:DWORD
EXTERN g_page_lock:QWORD

includelib kernel32.lib

PUBLIC FabricLeaseAcquire
PUBLIC FabricLeaseRelease
PUBLIC FabricLeaseEvict
PUBLIC FabricLeaseQuery

.code

; void* FabricLeaseAcquire(uint32_t page_id, uint32_t shard_slot, uint64_t shard_offset, uint32_t length)
; Returns buffer ptr in RAX and monotonic nonzero generation in RDX (or 0,0 on fail).
FabricLeaseAcquire PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    call FabricPageAcquire
    add rsp, 28h
    ret
FabricLeaseAcquire ENDP

; int FabricLeaseRelease(uint32_t page_id, uint64_t expected_gen) -> 1 ok, 0 fail/stale
FabricLeaseRelease PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    cmp qword ptr [g_page_table_base], 0
    je  flr_fail
    cmp ecx, dword ptr [g_page_capacity]
    jae flr_fail
    test rdx, rdx
    jz  flr_fail                    ; generation 0 is never valid!

    mov ebx, ecx                    ; page_id
    mov rsi, rdx                    ; expected_gen

    lea rcx, [g_page_lock]
    call AcquireSRWLockExclusive

    mov rax, rbx
    shl rax, PAGE_ENTRY_SHIFT
    add rax, qword ptr [g_page_table_base]
    cmp dword ptr [rax + PAGE_OFF_STATE], PAGE_RESIDENT
    jne flr_unlock_fail
    cmp qword ptr [rax + PAGE_OFF_GENERATION], rsi
    jne flr_unlock_fail
    mov ecx, dword ptr [rax + PAGE_OFF_PIN_COUNT]
    test ecx, ecx
    jz  flr_unlock_fail
    dec ecx
    mov dword ptr [rax + PAGE_OFF_PIN_COUNT], ecx

    lea rcx, [g_page_lock]
    call ReleaseSRWLockExclusive
    mov eax, 1
    add rsp, 28h
    pop rsi
    pop rbx
    ret

flr_unlock_fail:
    lea rcx, [g_page_lock]
    call ReleaseSRWLockExclusive
flr_fail:
    xor eax, eax
    add rsp, 28h
    pop rsi
    pop rbx
    ret
FabricLeaseRelease ENDP

; int FabricLeaseEvict(uint32_t page_id, uint64_t expected_gen) -> 1 evicted, 0 fail/stale/pinned
FabricLeaseEvict PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    cmp qword ptr [g_page_table_base], 0
    je  fle_fail
    cmp ecx, dword ptr [g_page_capacity]
    jae fle_fail
    test rdx, rdx
    jz  fle_fail

    mov ebx, ecx
    mov rsi, rdx

    ; Check generation matches before delegating to FabricPageEvict
    lea rcx, [g_page_lock]
    call AcquireSRWLockExclusive
    mov rax, rbx
    shl rax, PAGE_ENTRY_SHIFT
    add rax, qword ptr [g_page_table_base]
    cmp dword ptr [rax + PAGE_OFF_STATE], PAGE_RESIDENT
    jne fle_unlock_fail
    cmp qword ptr [rax + PAGE_OFF_GENERATION], rsi
    jne fle_unlock_fail
    cmp dword ptr [rax + PAGE_OFF_PIN_COUNT], 0
    jne fle_unlock_fail
    lea rcx, [g_page_lock]
    call ReleaseSRWLockExclusive

    mov ecx, ebx
    call FabricPageEvict
    add rsp, 28h
    pop rsi
    pop rbx
    ret

fle_unlock_fail:
    lea rcx, [g_page_lock]
    call ReleaseSRWLockExclusive
fle_fail:
    xor eax, eax
    add rsp, 28h
    pop rsi
    pop rbx
    ret
FabricLeaseEvict ENDP

; int FabricLeaseQuery(uint32_t page_id, uint64_t* gen_out) -> 1 resident, 0 not resident/invalid
FabricLeaseQuery PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    test rdx, rdx
    jz  flq_fail
    cmp qword ptr [g_page_table_base], 0
    je  flq_fail
    cmp ecx, dword ptr [g_page_capacity]
    jae flq_fail

    mov ebx, ecx                    ; page_id (saved!)
    mov rsi, rdx                    ; gen_out (saved across lock call!)

    lea rcx, [g_page_lock]
    call AcquireSRWLockExclusive

    mov rax, rbx
    shl rax, PAGE_ENTRY_SHIFT
    add rax, qword ptr [g_page_table_base]
    cmp dword ptr [rax + PAGE_OFF_STATE], PAGE_RESIDENT
    jne flq_unlock_fail
    mov rdx, qword ptr [rax + PAGE_OFF_GENERATION]
    mov qword ptr [rsi], rdx

    lea rcx, [g_page_lock]
    call ReleaseSRWLockExclusive
    mov eax, 1
    add rsp, 28h
    pop rsi
    pop rbx
    ret

flq_unlock_fail:
    lea rcx, [g_page_lock]
    call ReleaseSRWLockExclusive
flq_fail:
    xor eax, eax
    add rsp, 28h
    pop rsi
    pop rbx
    ret
FabricLeaseQuery ENDP

END
