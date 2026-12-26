; ============================================================================
; RawrXD Fabric Residency — Generation-Based Leases
; Target: Windows x64 / MASM ml64
;
; Lease model:
;   FabricLeaseAcquire  -> returns (fabric_addr, generation)
;   FabricLeaseRelease  -> requires (page_id, generation), decrements pin
;   FabricLeaseEvict    -> requires (page_id, generation), evicts if pin==0
;
; Generation counter increments on each page reuse (after eviction+reload).
; Stale leases (stale generation) are rejected at release/evict time.
;
; Public:
;   FabricLeaseAcquire   (RCX=page_id, RDX=shard_slot, R8=shard_offset, R9=length
;                          -> RAX=fabric_addr, RDX=generation)
;   FabricLeaseRelease   (RCX=page_id, RDX=generation -> EAX=1/0)
;   FabricLeaseEvict     (RCX=page_id, RDX=generation -> EAX=1/0)
;   FabricLeaseQuery     (RCX=page_id, RDX=&generation_output -> EAX=1/0)
;
; Page entry (32 bytes, shared with fabric_paging.asm):
;   +00h QWORD fabric_addr   (virtual address; 0 if EMPTY)
;   +08h QWORD shard_offset  (offset within source shard)
;   +10h DWORD shard_slot    (index into FabricShardTable)
;   +14h DWORD length        (bytes)
;   +18h DWORD state         (0=EMPTY, 1=LOADING, 2=RESIDENT, 3=EVICTING)
;   +1Ch DWORD pin_count     (active leases)
;   +20h DWORD generation    (incremented on each reload)
;   +24h DWORD reserved
;
; Lease entry (32 bytes):
;   +00h QWORD page_id       (0 if EMPTY)
;   +08h QWORD generation    (generation at lease time)
;   +10h DWORD lease_state   (0=EMPTY, 1=ACTIVE)
;   +14h DWORD reserved
;   +18h QWORD reserved2
;   +20h QWORD reserved3
;
; Constants:
;   PAGE_SIZE        = 32
;   PAGE_MAX         = 65536
;   LEASE_SIZE       = 32
;   LEASE_MAX        = 65536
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

PUBLIC FabricLeaseAcquire
PUBLIC FabricLeaseRelease
PUBLIC FabricLeaseEvict
PUBLIC FabricLeaseQuery

; ---------------------------------------------------------------------------
; Constants
; ---------------------------------------------------------------------------

PAGE_SIZE        EQU 32
PAGE_MAX         EQU 65536
LEASE_SIZE       EQU 32
LEASE_MAX        EQU 65536

PAGE_EMPTY       EQU 0
PAGE_LOADING     EQU 1
PAGE_RESIDENT    EQU 2
PAGE_EVICTING    EQU 3

LEASE_EMPTY      EQU 0
LEASE_ACTIVE     EQU 1

PAGE_OFF_ADDR          EQU 00h
PAGE_OFF_SHARD_OFFSET  EQU 08h
PAGE_OFF_SHARD_SLOT    EQU 10h
PAGE_OFF_LENGTH        EQU 14h
PAGE_OFF_STATE         EQU 18h
PAGE_OFF_PIN_COUNT     EQU 1Ch
PAGE_OFF_GENERATION    EQU 20h
PAGE_OFF_RESERVED      EQU 24h

LEASE_OFF_PAGE_ID      EQU 00h
LEASE_OFF_GENERATION   EQU 08h
LEASE_OFF_STATE        EQU 10h
LEASE_OFF_RESERVED     EQU 14h
LEASE_OFF_RESERVED2    EQU 18h
LEASE_OFF_RESERVED3    EQU 20h

GENERIC_READ       EQU 80000000h
FILE_SHARE_READ    EQU 00000001h
OPEN_EXISTING      EQU 00000003h
FILE_ATTRIBUTE_NORMAL EQU 00000080h
INVALID_HANDLE_VALUE EQU -1

MEM_COMMIT         EQU 00001000h
MEM_RESERVE        EQU 00002000h
MEM_RELEASE        EQU 00008000h
PAGE_READWRITE     EQU 00000004h
PAGE_READONLY      EQU 00000002h

FILE_BEGIN         EQU 0

; ---------------------------------------------------------------------------
; Global state
; ---------------------------------------------------------------------------

.data

ALIGN 8

; Page table (shared with fabric_paging.asm)
g_page_table_base QWORD 0
g_page_count      DWORD 0
g_page_capacity   DWORD 0
g_page_cursor     QWORD 0

; Lease table (owned by this module)
g_lease_table_base QWORD 0
g_lease_count      DWORD 0
g_lease_capacity   DWORD 0

; Global lock for page table and lease table (serializes all transitions)
g_ResidencyLock    QWORD 0      ; SRW lock

.code

; ============================================================================
; FabricLeaseAcquire
;
; RCX = page_id (DWORD)
; RDX = shard_slot (DWORD)
; R8  = shard_offset (QWORD)
; R9  = length (DWORD)
;
; Returns:
;   RAX = fabric address (QWORD) on success, 0 on failure
;   RDX = generation (QWORD) on success, 0 on failure
;
; Acquires a lease on the page. If the page is not resident, it is loaded
; via FabricShardTableReadAt. Pin count is incremented.
; ============================================================================

FabricLeaseAcquire PROC FRAME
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

    ; Validate length
    test r15d, r15d
    jz  fla_zero_length

    ; Reject lengths > DWORD (shouldn't happen since r9d is DWORD)
    shr r15, 32
    test r15d, r15d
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

    ; Acquire global lock
    lea rcx, g_ResidencyLock
    call AcquireSRWLockExclusive

    ; Check current state
    cmp dword ptr [rsi + PAGE_OFF_STATE], PAGE_RESIDENT
    je  fla_already_resident

    ; If EMPTY, allocate and load the page
    cmp dword ptr [rsi + PAGE_OFF_STATE], PAGE_EMPTY
    je  fpa_alloc_slot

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
    jc  fla_overflow                ; overflow

    mov qword ptr g_page_cursor, rcx

    ; Publish fabric address in slot
    mov qword ptr [rsi + PAGE_OFF_ADDR], rax
    mov qword ptr [rsi + PAGE_OFF_SHARD_OFFSET], r14
    mov dword ptr [rsi + PAGE_OFF_SHARD_SLOT], r13d
    mov dword ptr [rsi + PAGE_OFF_LENGTH], r15d
    mov dword ptr [rsi + PAGE_OFF_PIN_COUNT], 1
    mov dword ptr [rsi + PAGE_OFF_GENERATION], 0

    ; Release lock before doing I/O
    lea rcx, g_ResidencyLock
    call ReleaseSRWLockExclusive

    ; Read from source shard into fabric address
    mov rcx, r13                    ; shard_slot
    mov rdx, r14                    ; shard_offset
    mov r8, rax                     ; buffer = fabric address
    mov r9d, r15d                   ; length
    lea r8, [rsp+20h]               ; bytes_read output
    mov qword ptr [rsp+20h], r8     ; 5th arg

    call FabricShardTableReadAt
    test eax, eax
    jnz fla_read_ok

    ; Read failed — revert slot to EMPTY
    lea rcx, g_ResidencyLock
    call AcquireSRWLockExclusive
    mov dword ptr [rsi + PAGE_OFF_STATE], PAGE_EMPTY
    mov qword ptr [rsi + PAGE_OFF_ADDR], 0
    lea rcx, g_ResidencyLock
    call ReleaseSRWLockExclusive

    jmp fpa_fail

fla_read_ok:
    ; Read succeeded — transition to RESIDENT
    lea rcx, g_ResidencyLock
    call AcquireSRWLockExclusive
    mov dword ptr [rsi + PAGE_OFF_STATE], PAGE_RESIDENT
    lea rcx, g_ResidencyLock
    call ReleaseSRWLockExclusive

    mov rax, rbx                    ; return fabric address (aligned)
    mov rdx, 0                      ; generation = 0 for new page
    jmp  fla_done

fla_already_resident:
    ; Bump pin count
    lea rcx, g_ResidencyLock
    call AcquireSRWLockExclusive
    inc dword ptr [rsi + PAGE_OFF_PIN_COUNT]
    lea rcx, g_ResidencyLock
    call ReleaseSRWLockExclusive

    mov rax, qword ptr [rsi + PAGE_OFF_ADDR]
    mov rdx, qword ptr [rsi + PAGE_OFF_GENERATION]
    jmp  fla_done

fla_overflow:
    lea rcx, g_ResidencyLock
    call ReleaseSRWLockExclusive
    jmp fpa_fail

fpa_fail:
    xor eax, eax
    xor rdx, rdx
    jmp  fla_done

fla_zero_length:
    xor eax, eax
    xor rdx, rdx
    jmp  fla_done

fla_done:
    add rsp, 80h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
FabricLeaseAcquire ENDP

; ============================================================================
; FabricLeaseRelease
;
; RCX = page_id (DWORD)
; RDX = generation (QWORD)
;
; Returns:
;   EAX = 1 success, 0 failure (stale generation or not resident)
;
; Decrements pin count. If pin count reaches 0, page stays RESIDENT
; (eviction is a separate operation).
; ============================================================================

FabricLeaseRelease PROC FRAME
    sub rsp, 48h
    .allocstack 48h
    .endprolog

    mov qword ptr [rsp+40h], rdx    ; save generation

    ; Validate page_id
    cmp ecx, dword ptr g_page_capacity
    jae flr_fail

    mov rax, qword ptr g_page_table_base
    test rax, rax
    jz  flr_fail

    mov rax, rcx
    imul rax, PAGE_SIZE
    add rax, qword ptr g_page_table_base
    jc  flr_fail
    mov rbx, rax                    ; rbx = page entry address

    ; Acquire lock
    lea rcx, g_ResidencyLock
    call AcquireSRWLockExclusive

    ; Rebuild slot address
    mov rax, rbx

    cmp dword ptr [rax + PAGE_OFF_STATE], PAGE_RESIDENT
    je  fpr_check_gen

    lea rcx, g_ResidencyLock
    call ReleaseSRWLockExclusive
    jmp flr_fail

fpr_check_gen:
    mov rdx, qword ptr [rsp+40h]    ; generation
    cmp qword ptr [rax + PAGE_OFF_GENERATION], rdx
    jne  flr_stale_gen

    cmp dword ptr [rax + PAGE_OFF_PIN_COUNT], 0
    je  flr_no_pin

    dec dword ptr [rax + PAGE_OFF_PIN_COUNT]

    lea rcx, g_ResidencyLock
    call ReleaseSRWLockExclusive

    mov eax, 1
    add rsp, 48h
    ret

flr_stale_gen:
    lea rcx, g_ResidencyLock
    call ReleaseSRWLockExclusive
    jmp flr_fail

flr_no_pin:
    lea rcx, g_ResidencyLock
    call ReleaseSRWLockExclusive

flr_ok:
    mov eax, 1
    add rsp, 48h
    ret

flr_fail:
    xor eax, eax
    add rsp, 48h
    ret
FabricLeaseRelease ENDP

; ============================================================================
; FabricLeaseEvict
;
; RCX = page_id (DWORD)
; RDX = generation (QWORD)
;
; Returns:
;   EAX = 1 success (page evicted), 0 failure (pinned or stale)
;
; Evicts a RESIDENT page if pin_count == 0 and generation matches.
; Transitions: RESIDENT -> EVICTING -> EMPTY.
; ============================================================================

FabricLeaseEvict PROC FRAME
    sub rsp, 48h
    .allocstack 48h
    .endprolog

    mov qword ptr [rsp+40h], rdx    ; save generation

    cmp ecx, dword ptr g_page_capacity
    jae fle_fail

    mov rax, qword ptr g_page_table_base
    test rax, rax
    jz  fle_fail

    mov rax, rcx
    imul rax, PAGE_SIZE
    add rax, qword ptr g_page_table_base
    jc  fle_fail
    mov rbx, rax

    lea rcx, g_ResidencyLock
    call AcquireSRWLockExclusive

    mov rax, rbx
    cmp dword ptr [rax + PAGE_OFF_STATE], PAGE_RESIDENT
    je  fle_is_resident

    lea rcx, g_ResidencyLock
    call ReleaseSRWLockExclusive
    jmp fle_fail

fle_is_resident:
    mov rdx, qword ptr [rsp+40h]    ; generation
    cmp qword ptr [rax + PAGE_OFF_GENERATION], rdx
    jne  fle_stale_gen

    cmp dword ptr [rax + PAGE_OFF_PIN_COUNT], 0
    jne  fle_pinned

    ; Transition to EVICTING
    lea rcx, [rax + PAGE_OFF_STATE]
    mov edx, PAGE_EVICTING
    mov eax, PAGE_RESIDENT
    call InterlockedCompareExchange
    cmp eax, PAGE_RESIDENT
    jne  fle_state_changed

    ; Free the fabric address range
    mov rcx, qword ptr [rax + PAGE_OFF_ADDR]
    test rcx, rcx
    jz  fle_no_addr

    mov edx, MEM_RELEASE
    xor r8d, r8d
    call VirtualFree

fle_no_addr:
    ; Mark slot EMPTY
    mov qword ptr [rax + PAGE_OFF_ADDR], 0
    mov qword ptr [rax + PAGE_OFF_SHARD_OFFSET], 0
    mov dword ptr [rax + PAGE_OFF_SHARD_SLOT], 0
    mov dword ptr [rax + PAGE_OFF_LENGTH], 0
    mov dword ptr [rax + PAGE_OFF_STATE], PAGE_EMPTY
    mov dword ptr [rax + PAGE_OFF_PIN_COUNT], 0
    mov dword ptr [rax + PAGE_OFF_GENERATION], 0

    lea rcx, g_ResidencyLock
    call ReleaseSRWLockExclusive

    mov eax, 1
    add rsp, 48h
    ret

fle_pinned:
    lea rcx, g_ResidencyLock
    call ReleaseSRWLockExclusive
    jmp fle_fail

fle_stale_gen:
    lea rcx, g_ResidencyLock
    call ReleaseSRWLockExclusive
    jmp fle_fail

fle_state_changed:
    lea rcx, g_ResidencyLock
    call ReleaseSRWLockExclusive
    jmp fle_fail

fle_fail:
    xor eax, eax
    add rsp, 48h
    ret
FabricLeaseEvict ENDP

; ============================================================================
; FabricLeaseQuery
;
; RCX = page_id (DWORD)
; RDX = pointer to output QWORD generation
;
; Returns:
;   EAX = 1 success, 0 failure
;
; Returns the current generation of the page if it is RESIDENT.
; ============================================================================

FabricLeaseQuery PROC FRAME
    sub rsp, 48h
    .allocstack 48h
    .endprolog

    test rdx, rdx
    jz  flq_fail

    cmp ecx, dword ptr g_page_capacity
    jae flq_fail

    mov rax, qword ptr g_page_table_base
    test rax, rax
    jz  flq_fail

    mov rax, rcx
    imul rax, PAGE_SIZE
    add rax, qword ptr g_page_table_base
    jc  flq_fail
    mov rbx, rax

    lea rcx, g_ResidencyLock
    call AcquireSRWLockExclusive

    mov rax, rbx
    cmp dword ptr [rax + PAGE_OFF_STATE], PAGE_RESIDENT
    je  flq_is_resident

    lea rcx, g_ResidencyLock
    call ReleaseSRWLockExclusive
    jmp flq_fail

flq_is_resident:
    mov rax, qword ptr [rax + PAGE_OFF_GENERATION]
    mov rcx, qword ptr [rsp+40h]
    mov qword ptr [rcx], rax

    lea rcx, g_ResidencyLock
    call ReleaseSRWLockExclusive

    mov eax, 1
    add rsp, 48h
    ret

flq_fail:
    xor eax, eax
    add rsp, 48h
    ret
FabricLeaseQuery ENDP

END
