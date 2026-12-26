; ============================================================================
; fabric_paging.asm — Unified Page Acquisition & Eviction (Native x64 MASM)
; ============================================================================
; Repaired in place:
;   - Uses EXTERN globals from fabric_page_table.asm (zero duplicate globals)
;   - Unified state machine:
;       EMPTY -> RESERVED -> LOADING -> VERIFYING -> RESIDENT -> EVICTING -> EMPTY
;       with full rollback to EMPTY + FabricFreeExtent on every failure path
;   - Real physical RAM allocation via FabricAllocExtent (no fake bump cursor)
;   - Fixes r8 clobber before FabricShardTableReadAt & validates bytes_read == length
;   - Fixes SRW lock leaks & double-acquire deadlock on already-resident pages
;   - Fixes Row 9 (Reverse Reclamation): FabricPageEvict preserves slot pointer
;     in saved rbx, never dereferences RAX after InterlockedCompareExchange,
;     frees via FabricFreeExtent, and NEVER resets monotonic generation to 0
;   - Adds FabricPageEvictLruVictim for bounded-pool automatic reclamation
;   - Proper .pushreg/.allocstack/.endprolog and 16-byte alignment everywhere
; ============================================================================

OPTION CASEMAP:NONE

INCLUDE fabric_constants.inc
INCLUDE fabric_layout.inc

EXTERN AcquireSRWLockExclusive:PROC
EXTERN ReleaseSRWLockExclusive:PROC
EXTERN FabricShardTableReadAt:PROC
EXTERN FabricAllocExtent:PROC
EXTERN FabricFreeExtent:PROC

EXTERN g_page_table_base:QWORD
EXTERN g_page_count:DWORD
EXTERN g_page_capacity:DWORD
EXTERN g_page_lock:QWORD
EXTERN g_page_generation_seq:QWORD
EXTERN g_page_access_seq:QWORD

includelib kernel32.lib

PUBLIC FabricPageAcquire
PUBLIC FabricPageRelease
PUBLIC FabricPageEvict
PUBLIC FabricPageEvictLruVictim

.code

; void* FabricPageAcquire(uint32_t page_id, uint32_t shard_slot, uint64_t shard_offset, uint32_t length)
; Returns physical RAM pointer in RAX (and current monotonic generation in RDX), or NULL on failure.
; Entry RSP: 8 mod 16. 7 pushes (56B) + 40h (64B) = 120B -> RSP 0 mod 16.
FabricPageAcquire PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    push r14
    .pushreg r14
    push r15
    .pushreg r15
    sub rsp, 40h
    .allocstack 40h
    .endprolog

    ; Validate args (do NOT shr r9/r15!)
    test r9d, r9d
    jz  fpa_fail
    cmp qword ptr [g_page_table_base], 0
    je  fpa_fail
    cmp ecx, dword ptr [g_page_capacity]
    jae fpa_fail

    mov r12d, ecx                   ; r12 = page_id
    mov r13d, edx                   ; r13 = shard_slot
    mov r14, r8                     ; r14 = shard_offset
    mov r15d, r9d                   ; r15 = length

    ; Compute slot pointer rsi = g_page_table_base + (page_id << 6)
    mov rax, r12
    shl rax, PAGE_ENTRY_SHIFT
    add rax, qword ptr [g_page_table_base]
    mov rsi, rax

    ; Lock table to inspect/transition state
    lea rcx, [g_page_lock]
    call AcquireSRWLockExclusive

    mov eax, dword ptr [rsi + PAGE_OFF_STATE]
    cmp eax, PAGE_RESIDENT
    je  fpa_already_resident
    cmp eax, PAGE_EMPTY
    jne fpa_unlock_fail             ; busy (RESERVED/LOADING/VERIFYING/EVICTING) -> release lock & fail!

    ; Transition EMPTY -> RESERVED
    mov dword ptr [rsi + PAGE_OFF_STATE], PAGE_RESERVED
    mov dword ptr [rsi + PAGE_OFF_SHARD_SLOT], r13d
    mov qword ptr [rsi + PAGE_OFF_SHARD_OFFSET], r14
    mov dword ptr [rsi + PAGE_OFF_LENGTH], r15d
    mov dword ptr [rsi + PAGE_OFF_PIN_COUNT], 1

    ; Release lock during allocation & disk I/O
    lea rcx, [g_page_lock]
    call ReleaseSRWLockExclusive

    ; Allocate bounded physical RAM extent
    mov rcx, r15
    lea rdx, [rsp+30h]              ; alloc_bytes_out
    call FabricAllocExtent
    test rax, rax
    jz  fpa_rollback_empty          ; OOM -> rollback RESERVED -> EMPTY
    mov rbx, rax                    ; rbx = physical RAM buffer
    mov rdi, qword ptr [rsp+30h]    ; rdi = alloc_bytes

    ; Transition RESERVED -> LOADING
    lea rcx, [g_page_lock]
    call AcquireSRWLockExclusive
    mov qword ptr [rsi + PAGE_OFF_ADDR], rbx
    mov qword ptr [rsi + PAGE_OFF_ALLOC_BYTES], rdi
    mov dword ptr [rsi + PAGE_OFF_STATE], PAGE_LOADING
    lea rcx, [g_page_lock]
    call ReleaseSRWLockExclusive

    ; Read real shard bytes into rbx:
    ; FabricShardTableReadAt(slot=ecx, offset=rdx, dest=r8, length=r9d, &bytes_read=[rsp+20h])
    mov qword ptr [rsp+38h], 0      ; bytes_read = 0
    lea rax, [rsp+38h]              ; use RAX (NOT R8!) to avoid clobbering dest buffer!
    mov qword ptr [rsp+20h], rax    ; 5th arg = &bytes_read
    mov ecx, r13d
    mov rdx, r14
    mov r8, rbx                     ; dest = allocated physical buffer
    mov r9d, r15d
    call FabricShardTableReadAt
    test eax, eax
    jz  fpa_rollback_free

    ; Validate exact bytes_read == length
    mov rax, qword ptr [rsp+38h]
    cmp rax, r15
    jne fpa_rollback_free

    ; Transition LOADING -> VERIFYING -> RESIDENT with monotonic nonzero generation
    lea rcx, [g_page_lock]
    call AcquireSRWLockExclusive
    mov dword ptr [rsi + PAGE_OFF_STATE], PAGE_VERIFYING
    inc qword ptr [g_page_generation_seq]
    mov rdx, qword ptr [g_page_generation_seq]
    mov qword ptr [rsi + PAGE_OFF_GENERATION], rdx
    inc qword ptr [g_page_access_seq]
    mov rax, qword ptr [g_page_access_seq]
    mov qword ptr [rsi + PAGE_OFF_LAST_ACCESS], rax
    mov dword ptr [rsi + PAGE_OFF_STATE], PAGE_RESIDENT
    mov rdi, rdx                    ; save generation across unlock
    lea rcx, [g_page_lock]
    call ReleaseSRWLockExclusive

    mov rax, rbx                    ; return physical buffer ptr
    mov rdx, rdi                    ; return monotonic nonzero generation
    jmp fpa_done

fpa_already_resident:
    ; K7: a resident page may be returned only if its full identity matches the request.
    cmp dword ptr [rsi + PAGE_OFF_SHARD_SLOT], r13d
    jne fpa_identity_mismatch
    cmp qword ptr [rsi + PAGE_OFF_SHARD_OFFSET], r14
    jne fpa_identity_mismatch
    cmp dword ptr [rsi + PAGE_OFF_LENGTH], r15d
    jne fpa_identity_mismatch
    ; Lock is ALREADY held — do NOT re-acquire (fixes instant deadlock!)
    inc dword ptr [rsi + PAGE_OFF_PIN_COUNT]
    inc qword ptr [g_page_access_seq]
    mov rax, qword ptr [g_page_access_seq]
    mov qword ptr [rsi + PAGE_OFF_LAST_ACCESS], rax
    mov rbx, qword ptr [rsi + PAGE_OFF_ADDR]
    mov rdi, qword ptr [rsi + PAGE_OFF_GENERATION]
    lea rcx, [g_page_lock]
    call ReleaseSRWLockExclusive
    mov rax, rbx
    mov rdx, rdi
    jmp fpa_done

fpa_rollback_free:
    mov rcx, rbx
    mov rdx, rdi
    call FabricFreeExtent
fpa_rollback_empty:
    lea rcx, [g_page_lock]
    call AcquireSRWLockExclusive
    mov qword ptr [rsi + PAGE_OFF_ADDR], 0
    mov qword ptr [rsi + PAGE_OFF_ALLOC_BYTES], 0
    mov dword ptr [rsi + PAGE_OFF_LENGTH], 0
    mov dword ptr [rsi + PAGE_OFF_PIN_COUNT], 0
    mov dword ptr [rsi + PAGE_OFF_STATE], PAGE_EMPTY
    lea rcx, [g_page_lock]
    call ReleaseSRWLockExclusive
    jmp fpa_fail

fpa_identity_mismatch:
    ; Identity differs: do not hand out another range's buffer. Caller sees failure.
fpa_unlock_fail:
    lea rcx, [g_page_lock]
    call ReleaseSRWLockExclusive
fpa_fail:
    xor eax, eax
    xor edx, edx
fpa_done:
    add rsp, 40h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
FabricPageAcquire ENDP

; int FabricPageRelease(uint32_t page_id) -> 1 success, 0 fail
; Entry RSP: 8 mod 16. 1 push (8B) + 20h (32B) = 40B -> RSP 0 mod 16.
FabricPageRelease PROC FRAME
    push rbx
    .pushreg rbx
    sub rsp, 20h
    .allocstack 20h
    .endprolog

    cmp qword ptr [g_page_table_base], 0
    je  fpr_fail
    cmp ecx, dword ptr [g_page_capacity]
    jae fpr_fail

    mov rax, rcx
    shl rax, PAGE_ENTRY_SHIFT
    add rax, qword ptr [g_page_table_base]
    mov rbx, rax

    lea rcx, [g_page_lock]
    call AcquireSRWLockExclusive

    cmp dword ptr [rbx + PAGE_OFF_STATE], PAGE_RESIDENT
    jne fpr_unlock_fail
    mov eax, dword ptr [rbx + PAGE_OFF_PIN_COUNT]
    test eax, eax
    jz  fpr_unlock_fail
    dec eax
    mov dword ptr [rbx + PAGE_OFF_PIN_COUNT], eax

    lea rcx, [g_page_lock]
    call ReleaseSRWLockExclusive
    mov eax, 1
    add rsp, 20h
    pop rbx
    ret

fpr_unlock_fail:
    lea rcx, [g_page_lock]
    call ReleaseSRWLockExclusive
fpr_fail:
    xor eax, eax
    add rsp, 20h
    pop rbx
    ret
FabricPageRelease ENDP

; int FabricPageEvict(uint32_t page_id) -> 1 evicted, 0 failed/pinned/not resident
; Fixes Row 9 root cause:
;   - Preserves slot pointer in saved rbx (never uses RAX after atomic/Win32 call)
;   - Frees extent via FabricFreeExtent (never reversed VirtualFree)
;   - Preserves monotonic generation (never resets generation to 0!)
; Entry RSP: 8 mod 16. 3 pushes (24B) + 20h (32B) = 56B -> RSP 0 mod 16.
FabricPageEvict PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp, 20h
    .allocstack 20h
    .endprolog

    cmp qword ptr [g_page_table_base], 0
    je  fpe_fail
    cmp ecx, dword ptr [g_page_capacity]
    jae fpe_fail

    mov rax, rcx
    shl rax, PAGE_ENTRY_SHIFT
    add rax, qword ptr [g_page_table_base]
    mov rbx, rax                    ; rbx = slot pointer (preserved across calls!)

    lea rcx, [g_page_lock]
    call AcquireSRWLockExclusive

    cmp dword ptr [rbx + PAGE_OFF_STATE], PAGE_RESIDENT
    jne fpe_unlock_fail
    cmp dword ptr [rbx + PAGE_OFF_PIN_COUNT], 0
    jne fpe_unlock_fail

    ; Transition RESIDENT -> EVICTING under lock
    mov dword ptr [rbx + PAGE_OFF_STATE], PAGE_EVICTING
    mov rsi, qword ptr [rbx + PAGE_OFF_ADDR]
    mov rdi, qword ptr [rbx + PAGE_OFF_ALLOC_BYTES]
    mov qword ptr [rbx + PAGE_OFF_ADDR], 0
    mov qword ptr [rbx + PAGE_OFF_ALLOC_BYTES], 0
    mov qword ptr [rbx + PAGE_OFF_SHARD_OFFSET], 0
    mov dword ptr [rbx + PAGE_OFF_SHARD_SLOT], 0
    mov dword ptr [rbx + PAGE_OFF_LENGTH], 0
    ; Bump generation monotonically so any stale lease fails generation check!
    inc qword ptr [g_page_generation_seq]
    mov rax, qword ptr [g_page_generation_seq]
    mov qword ptr [rbx + PAGE_OFF_GENERATION], rax
    mov dword ptr [rbx + PAGE_OFF_STATE], PAGE_EMPTY

    lea rcx, [g_page_lock]
    call ReleaseSRWLockExclusive

    ; Return physical RAM extent to bounded allocator outside page lock
    test rsi, rsi
    jz  fpe_ok
    mov rcx, rsi
    mov rdx, rdi
    call FabricFreeExtent

fpe_ok:
    mov eax, 1
    add rsp, 20h
    pop rdi
    pop rsi
    pop rbx
    ret

fpe_unlock_fail:
    lea rcx, [g_page_lock]
    call ReleaseSRWLockExclusive
fpe_fail:
    xor eax, eax
    add rsp, 20h
    pop rdi
    pop rsi
    pop rbx
    ret
FabricPageEvict ENDP

; int FabricPageEvictLruVictim(uint32_t* evicted_page_id_out) -> 1 evicted, 0 none evictable
; Scans page table for unpinned RESIDENT page with lowest LAST_ACCESS tick and evicts it.
FabricPageEvictLruVictim PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    mov r12, rcx                    ; optional out ptr
    cmp qword ptr [g_page_table_base], 0
    je  fpl_fail

    lea rcx, [g_page_lock]
    call AcquireSRWLockExclusive

    mov rsi, qword ptr [g_page_table_base]
    mov edi, dword ptr [g_page_capacity]
    xor ebx, ebx
    mov r8d, -1                     ; best page_id (-1 = none)
    mov r9, -1                      ; best last_access (UINT64_MAX)
fpl_scan:
    cmp ebx, edi
    jae fpl_scan_done
    mov rax, rbx
    shl rax, PAGE_ENTRY_SHIFT
    add rax, rsi
    cmp dword ptr [rax + PAGE_OFF_STATE], PAGE_RESIDENT
    jne fpl_next
    cmp dword ptr [rax + PAGE_OFF_PIN_COUNT], 0
    jne fpl_next
    mov rdx, qword ptr [rax + PAGE_OFF_LAST_ACCESS]
    cmp rdx, r9
    jae fpl_next
    mov r9, rdx
    mov r8d, ebx
fpl_next:
    inc ebx
    jmp fpl_scan

fpl_scan_done:
    mov ebx, r8d                    ; save chosen victim across unlock
    lea rcx, [g_page_lock]
    call ReleaseSRWLockExclusive

    cmp ebx, -1
    je  fpl_fail
    mov ecx, ebx
    call FabricPageEvict
    test eax, eax
    jz  fpl_fail
    test r12, r12
    jz  fpl_ok
    mov dword ptr [r12], ebx
fpl_ok:
    mov eax, 1
    add rsp, 28h
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

fpl_fail:
    xor eax, eax
    add rsp, 28h
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
FabricPageEvictLruVictim ENDP

END
