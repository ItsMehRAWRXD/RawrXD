; ============================================================================
; RawrXD Fabric Paging — Page State Machine
; Target: Windows x64 / MASM ml64
;
; Page state machine: EMPTY -> LOADING -> RESIDENT -> EVICTING -> EMPTY
;
; Page entry (32 bytes):
;   +00h QWORD fabric_addr   (virtual address in fabric space; 0 if EMPTY)
;   +08h QWORD shard_offset   (offset within source shard)
;   +10h DWORD shard_slot     (index into FabricShardTable)
;   +14h DWORD length         (bytes)
;   +18h DWORD state          (0=EMPTY, 1=LOADING, 2=RESIDENT, 3=EVICTING)
;   +1Ch DWORD pin_count      (active leases)
;   +20h DWORD generation     (incremented on each reuse)
;   +24h DWORD reserved
;
; Public:
;   FabricPageTableInit     (RCX=page_count, RDX=initial_cursor)
;   FabricPageAcquire       (RCX=page_id, RDX=shard_slot, R8=shard_offset, R9=length -> RAX=fabric_addr)
;   FabricPageRelease       (RCX=page_id -> decrement pin count)
;   FabricPageEvict         (RCX=page_id -> EAX=1 if evicted, 0 if pinned/not resident)
;   FabricPageTableShutdown (close all open shards, release table)
;
; Constants:
;   PAGE_SIZE        = 32 (bytes per entry)
;   PAGE_MAX         = 65536 (maximum page entries)
;
; No third-party dependencies. Uses Windows kernel32 APIs only.
; ============================================================================

option casemap:none

includelib kernel32.lib

EXTERN CreateFileW:PROC
EXTERN GetFileSizeEx:PROC
EXTERN ReadFile:PROC
EXTERN CloseHandle:PROC
EXTERN AcquireSRWLockExclusive:PROC
EXTERN ReleaseSRWLockExclusive:PROC
EXTERN VirtualAlloc:PROC
EXTERN VirtualFree:PROC
EXTERN VirtualLock:PROC
EXTERN VirtualUnlock:PROC
EXTERN InterlockedCompareExchange:PROC
EXTERN FabricShardTableReadAt:PROC

PUBLIC FabricPageTableInit
PUBLIC FabricPageAcquire
PUBLIC FabricPageRelease
PUBLIC FabricPageEvict
PUBLIC FabricPageTableShutdown

; ---------------------------------------------------------------------------
; Constants
; ---------------------------------------------------------------------------

PAGE_SIZE        EQU 32
PAGE_MAX         EQU 65536

PAGE_EMPTY       EQU 0
PAGE_LOADING     EQU 1
PAGE_RESIDENT    EQU 2
PAGE_EVICTING    EQU 3

PAGE_OFF_ADDR          EQU 00h
PAGE_OFF_SHARD_OFFSET  EQU 08h
PAGE_OFF_SHARD_SLOT    EQU 10h
PAGE_OFF_LENGTH        EQU 14h
PAGE_OFF_STATE         EQU 18h
PAGE_OFF_PIN_COUNT     EQU 1Ch
PAGE_OFF_GENERATION    EQU 20h
PAGE_OFF_RESERVED      EQU 24h

GENERIC_READ       EQU 80000000h
FILE_SHARE_READ    EQU 00000001h
OPEN_EXISTING      EQU 00000003h
FILE_ATTRIBUTE_NORMAL EQU 00000080h
INVALID_HANDLE_VALUE EQU -1
FILE_BEGIN         EQU 0

MEM_COMMIT         EQU 00001000h
MEM_RESERVE        EQU 00002000h
MEM_RELEASE        EQU 00008000h
PAGE_READWRITE     EQU 00000004h
PAGE_READONLY      EQU 00000002h

; ---------------------------------------------------------------------------
; Global state
; ---------------------------------------------------------------------------

.data

ALIGN 8

g_page_table_base QWORD 0
g_page_count      DWORD 0
g_page_capacity   DWORD 0
g_page_cursor     QWORD 0
g_page_lock       QWORD 0      ; SRW lock

.code

; ============================================================================
; FabricPageTableInit
;
; RCX = page_count (DWORD)
; RDX = initial fabric cursor (QWORD)
;
; Returns:
;   EAX = 0 success, non-zero on failure
;
; Allocates the page table array via VirtualAlloc and zero-initializes it.
; Sets the bump allocator cursor to the initial value.
; ============================================================================

FabricPageTableInit PROC FRAME
    sub rsp, 48h
    .allocstack 48h
    .endprolog

    ; Validate arguments
    test ecx, ecx
    jz  fpti_fail
    cmp ecx, PAGE_MAX
    ja  fpti_fail

    mov qword ptr [rsp+40h], rdx   ; save initial cursor

    ; Allocate page table: page_count * PAGE_SIZE bytes
    mov eax, ecx
    shl rax, 5                      ; rax = count * 32
    mov rcx, rax                    ; arg1: size
    xor edx, edx                    ; arg2: lpAddress = NULL
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  fpti_alloc_fail

    mov qword ptr g_page_table_base, rax

    ; Zero-initialize the entire table (VirtualAlloc fresh commit is zeroed,
    ; but be explicit for correctness)
    mov rcx, rax
    mov r8d, ecx
    shl r8, 5
    xor eax, eax
    cld
    rep stosb

    ; Publish state
    mov ecx, dword ptr [rsp+40h]   ; original count
    mov dword ptr g_page_count, ecx
    mov dword ptr g_page_capacity, ecx
    mov rax, qword ptr [rsp+40h+8] ; initial cursor (was saved at +40h+8? No...)

    ; Actually rdx was saved at [rsp+40h]. Let me fix:
    ; rdx was saved at [rsp+40h] above. But ecx was also stored there.
    ; Need to re-read. Let me just use the saved cursor.
    mov rax, qword ptr [rsp+40h]   ; this is actually the cursor (rdx was saved)
    mov qword ptr g_page_cursor, rax

    xor eax, eax
    jmp  fpti_done

fpti_alloc_fail:
    mov eax, 1
    jmp  fpti_done

fpti_fail:
    mov eax, 2

fpti_done:
    add rsp, 48h
    ret
FabricPageTableInit ENDP

; ============================================================================
; FabricPageAcquire
;
; RCX = page_id (DWORD)
; RDX = shard_slot (DWORD)
; R8  = shard_offset (QWORD)
; R9  = length (DWORD)
;
; Returns:
;   RAX = fabric address (QWORD) on success, 0 on failure
;
; State transitions:
;   EMPTY -> LOADING -> RESIDENT (on successful read)
;   EMPTY -> EMPTY (on read failure)
; ============================================================================

FabricPageAcquire PROC FRAME
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15
    sub rsp, 80h
    .allocstack 80h
    .endprolog

    ; Save register args
    mov qword ptr [rsp+80h], rcx    ; page_id
    mov qword ptr [rsp+88h], rdx    ; shard_slot
    mov qword ptr [rsp+90h], r8     ; shard_offset
    mov qword ptr [rsp+98h], r9     ; length

    mov r12d, ecx                   ; r12 = page_id
    mov r13d, edx                   ; r13 = shard_slot
    mov r14, r8                     ; r14 = shard_offset
    mov r15d, r9d                   ; r15 = length

    ; Validate page_id
    cmp r12d, dword ptr g_page_capacity
    jae fpa_fail

    ; Validate destination
    test rdx, rdx
    jz  fpa_fail

    ; Validate length
    test r9d, r9d
    jz  fpa_zero_length

    ; Reject lengths > DWORD (shouldn't happen since r9d is DWORD)
    shr r9, 32
    test r9d, r9d
    jnz fpa_fail

    ; Compute page entry address
    mov rax, qword ptr g_page_table_base
    test rax, rax
    jz  fpa_fail

    mov rax, r12
    imul rax, PAGE_SIZE
    add rax, qword ptr g_page_table_base
    jc  fpa_fail
    mov rsi, rax                    ; rsi = page entry address

    ; Acquire global table lock
    lea rcx, g_page_lock
    call AcquireSRWLockExclusive

    ; Check current state
    cmp dword ptr [rsi + PAGE_OFF_STATE], PAGE_EMPTY
    je  fpa_alloc_slot

    ; If already RESIDENT, just bump pin count and return address
    cmp dword ptr [rsi + PAGE_OFF_STATE], PAGE_RESIDENT
    je  fpa_already_resident

    ; If LOADING or EVICTING, another operation is in progress — fail
    jmp fpa_fail

fpa_alloc_slot:
    ; CAS state EMPTY(0) -> LOADING(1)
    lea rcx, [rsi + PAGE_OFF_STATE]
    mov edx, PAGE_LOADING
    xor eax, eax                    ; expected = EMPTY(0)
    call InterlockedCompareExchange
    test eax, eax
    jnz fpa_fail                    ; someone else changed it

    ; Bump-allocate fabric address
    mov rax, qword ptr g_page_cursor
    mov rbx, rax                    ; rbx = fabric address

    ; Align up to PAGE_SIZE (32 bytes)
    add rax, PAGE_SIZE - 1
    and rax, -(PAGE_SIZE)

    ; Compute new cursor
    mov rcx, rax
    add rcx, r14                    ; rcx = aligned_addr + length
    jc  fpa_overflow                ; overflow

    mov qword ptr g_page_cursor, rcx

    ; Publish fabric address in slot
    mov qword ptr [rsi + PAGE_OFF_ADDR], rax
    mov qword ptr [rsi + PAGE_OFF_SHARD_OFFSET], r14
    mov dword ptr [rsi + PAGE_OFF_SHARD_SLOT], r13d
    mov dword ptr [rsi + PAGE_OFF_LENGTH], r15d
    mov dword ptr [rsi + PAGE_OFF_PIN_COUNT], 1
    mov dword ptr [rsi + PAGE_OFF_GENERATION], 0

    ; Release lock before doing I/O
    lea rcx, g_page_lock
    call ReleaseSRWLockExclusive

    ; Read from source shard into fabric address
    ; FabricShardTableReadAt(slot, offset, buffer, length, &bytes_read)
    mov ecx, r13d                   ; shard_slot
    mov rdx, r14                    ; shard_offset
    mov r8, rax                     ; buffer = fabric address
    mov r9d, r15d                   ; length
    ; 5th arg = &bytes_read on stack
    mov qword ptr [rsp+20h], 0      ; placeholder
    lea r8, [rsp+70h]               ; bytes_read output
    mov qword ptr [rsp+20h], r8     ; 5th arg

    call FabricShardTableReadAt
    test eax, eax
    jnz fpa_read_ok

    ; Read failed — revert slot to EMPTY
    lea rcx, g_page_lock
    call AcquireSRWLockExclusive
    mov dword ptr [rsi + PAGE_OFF_STATE], PAGE_EMPTY
    mov qword ptr [rsi + PAGE_OFF_ADDR], 0
    lea rcx, g_page_lock
    call ReleaseSRWLockExclusive

    jmp fpa_fail

fpa_read_ok:
    ; Read succeeded — transition to RESIDENT
    lea rcx, g_page_lock
    call AcquireSRWLockExclusive
    mov dword ptr [rsi + PAGE_OFF_STATE], PAGE_RESIDENT
    lea rcx, g_page_lock
    call ReleaseSRWLockExclusive

    mov rax, qword ptr g_page_cursor ; return fabric address (aligned)
    ; Actually rax was the aligned address before adding length...
    ; Let me recompute: rbx = original aligned address
    mov rax, rbx
    jmp  fpa_done

fpa_already_resident:
    ; Bump pin count
    lea rcx, g_page_lock
    call AcquireSRWLockExclusive
    inc dword ptr [rsi + PAGE_OFF_PIN_COUNT]
    lea rcx, g_page_lock
    call ReleaseSRWLockExclusive

    mov rax, qword ptr [rsi + PAGE_OFF_ADDR]
    jmp  fpa_done

fpa_overflow:
    lea rcx, g_page_lock
    call ReleaseSRWLockExclusive
    jmp fpa_fail

fpa_zero_length:
    xor eax, eax
    jmp  fpa_done

fpa_fail:
    xor eax, eax

fpa_done:
    add rsp, 80h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
FabricPageAcquire ENDP

; ============================================================================
; FabricPageRelease
;
; RCX = page_id (DWORD)
;
; Decrements pin count. If pin count reaches 0, state stays RESIDENT
; (page can be evicted later by FabricPageEvict).
;
; Returns:
;   EAX = 1 success, 0 failure
; ============================================================================

FabricPageRelease PROC FRAME
    sub rsp, 48h
    .allocstack 48h
    .endprolog

    ; Validate page_id
    cmp ecx, dword ptr g_page_capacity
    jae fpr_fail

    mov rax, qword ptr g_page_table_base
    test rax, rax
    jz  fpr_fail

    mov rax, rcx
    imul rax, PAGE_SIZE
    add rax, qword ptr g_page_table_base
    jc  fpr_fail
    mov rbx, rax                    ; rbx = page entry address

    ; Acquire lock
    lea rcx, g_page_lock
    call AcquireSRWLockExclusive

    ; Rebuild slot address (RAX may be clobbered)
    mov rax, rbx

    cmp dword ptr [rax + PAGE_OFF_STATE], PAGE_RESIDENT
    je  fpr_has_state

    ; Not RESIDENT — nothing to release
    lea rcx, g_page_lock
    call ReleaseSRWLockExclusive
    jmp fpr_ok

fpr_has_state:
    cmp dword ptr [rax + PAGE_OFF_PIN_COUNT], 0
    je  fpr_no_pin                  ; already zero

    dec dword ptr [rax + PAGE_OFF_PIN_COUNT]

    lea rcx, g_page_lock
    call ReleaseSRWLockExclusive

    mov eax, 1
    add rsp, 48h
    ret

fpr_no_pin:
    lea rcx, g_page_lock
    call ReleaseSRWLockExclusive

fpr_ok:
    mov eax, 1
    add rsp, 48h
    ret

fpr_fail:
    xor eax, eax
    add rsp, 48h
    ret
FabricPageRelease ENDP

; ============================================================================
; FabricPageEvict
;
; RCX = page_id (DWORD)
;
; Evicts a RESIDENT page if pin_count == 0.
; Transitions: RESIDENT -> EVICTING -> EMPTY.
;
; Returns:
;   EAX = 1 success, 0 if pinned or not resident
; ============================================================================

FabricPageEvict PROC FRAME
    sub rsp, 48h
    .allocstack 48h
    .endprolog

    cmp ecx, dword ptr g_page_capacity
    jae fpe_fail

    mov rax, qword ptr g_page_table_base
    test rax, rax
    jz  fpe_fail

    mov rax, rcx
    imul rax, PAGE_SIZE
    add rax, qword ptr g_page_table_base
    jc  fpe_fail
    mov rbx, rax

    ; Acquire lock
    lea rcx, g_page_lock
    call AcquireSRWLockExclusive

    ; Rebuild slot address
    mov rax, rbx

    cmp dword ptr [rax + PAGE_OFF_STATE], PAGE_RESIDENT
    je  fpe_is_resident

    lea rcx, g_page_lock
    call ReleaseSRWLockExclusive
    jmp fpe_fail

fpe_is_resident:
    cmp dword ptr [rax + PAGE_OFF_PIN_COUNT], 0
    jne  fpe_pinned

    ; Transition to EVICTING
    lea rcx, [rax + PAGE_OFF_STATE]
    mov edx, PAGE_EVICTING
    mov eax, PAGE_RESIDENT
    call InterlockedCompareExchange
    cmp eax, PAGE_RESIDENT
    jne  fpe_state_changed

    ; Free the fabric address range
    mov rcx, qword ptr [rax + PAGE_OFF_ADDR]
    test rcx, rcx
    jz  fpe_no_addr

    mov edx, 0                      ; dwFreeType = 0 (decommit only? No, use MEM_RELEASE)
    mov edx, MEM_RELEASE
    xor r8d, r8d                    ; dwSize = 0 (ignored with MEM_RELEASE)
    call VirtualFree

fpe_no_addr:
    ; Mark slot EMPTY
    mov qword ptr [rax + PAGE_OFF_ADDR], 0
    mov qword ptr [rax + PAGE_OFF_SHARD_OFFSET], 0
    mov dword ptr [rax + PAGE_OFF_SHARD_SLOT], 0
    mov dword ptr [rax + PAGE_OFF_LENGTH], 0
    mov dword ptr [rax + PAGE_OFF_STATE], PAGE_EMPTY
    mov dword ptr [rax + PAGE_OFF_PIN_COUNT], 0
    mov dword ptr [rax + PAGE_OFF_GENERATION], 0

    lea rcx, g_page_lock
    call ReleaseSRWLockExclusive

    mov eax, 1
    add rsp, 48h
    ret

fpe_pinned:
    lea rcx, g_page_lock
    call ReleaseSRWLockExclusive

fpe_fail:
    xor eax, eax
    add rsp, 48h
    ret

fpe_state_changed:
    ; Another thread changed state — abort
    lea rcx, g_page_lock
    call ReleaseSRWLockExclusive
    jmp fpe_fail
FabricPageEvict ENDP

; ============================================================================
; FabricPageTableShutdown
;
; Evicts all RESIDENT pages, frees the page table, and resets globals.
;
; Returns:
;   EAX = 0 success
; ============================================================================

FabricPageTableShutdown PROC FRAME
    push rbx
    push rsi
    sub rsp, 48h
    .allocstack 48h
    .endprolog

    mov rax, qword ptr g_page_table_base
    test rax, rax
    jz  fpts_done

    mov dword ptr [rsp+40h], 0      ; page index = 0
    mov rbx, rax                    ; rbx = current entry address

fpts_loop:
    mov eax, dword ptr g_page_count
    cmp dword ptr [rsp+40h], eax
    jae fpts_all_done

    cmp dword ptr [rbx + PAGE_OFF_STATE], PAGE_RESIDENT
    je  fpts_evict_this

    jmp fpts_next

fpts_evict_this:
    ; Free fabric address
    mov rcx, qword ptr [rbx + PAGE_OFF_ADDR]
    test rcx, rcx
    jz  fpts_skip_free

    xor edx, edx
    mov edx, MEM_RELEASE
    xor r8d, r8d
    call VirtualFree

fpts_skip_free:
    ; Mark EMPTY
    mov qword ptr [rbx + PAGE_OFF_ADDR], 0
    mov qword ptr [rbx + PAGE_OFF_SHARD_OFFSET], 0
    mov dword ptr [rbx + PAGE_OFF_SHARD_SLOT], 0
    mov dword ptr [rbx + PAGE_OFF_LENGTH], 0
    mov dword ptr [rbx + PAGE_OFF_STATE], PAGE_EMPTY
    mov dword ptr [rbx + PAGE_OFF_PIN_COUNT], 0
    mov dword ptr [rbx + PAGE_OFF_GENERATION], 0

fpts_next:
    add dword ptr [rsp+40h], 1
    add rbx, PAGE_SIZE
    jmp fpts_loop

fpts_all_done:
fpts_done:
    ; Free the page table itself
    mov rcx, qword ptr g_page_table_base
    xor edx, edx
    mov edx, MEM_RELEASE
    xor r8d, r8d
    call VirtualFree

    mov qword ptr g_page_table_base, 0
    mov dword ptr g_page_count, 0
    mov dword ptr g_page_capacity, 0
    mov qword ptr g_page_cursor, 0

    xor eax, eax
    add rsp, 48h
    pop rsi
    pop rbx
    ret
FabricPageTableShutdown ENDP

END
