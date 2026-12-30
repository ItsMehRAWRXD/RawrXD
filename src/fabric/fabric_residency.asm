; ============================================================================
; RawrXD Fabric Residency
; Target: Windows x64 / MASM ml64
;
; 1. Generation-based leases over the shared page table (fabric_paging.asm).
;    FabricLeaseInit      (RCX=budget_bytes) -> EAX 1/0
;    FabricLeaseShutdown  -> EAX 1/0 (fails while leases are pinned)
;    FabricLeaseAcquire   (RCX=page_id, RDX=shard_slot, R8=shard_offset,
;                          R9=length) -> RAX=addr, RDX=generation
;    FabricLeaseAcquireEx (same, [rsp+20h]=&generation) -> RAX=addr
;    FabricLeaseRelease   (RCX=page_id, RDX=generation) -> EAX 1/0
;    FabricLeaseEvict     (RCX=page_id, RDX=generation) -> EAX 1/0
;    FabricLeaseQuery     (RCX=page_id, RDX=&generation) -> EAX 1/0
;
; 2. FabricSpace: one 3,200 GiB logical address space over read-only
;    file-backed shard mappings.
;    FabricSpaceInit      (RCX=view_budget_bytes) -> EAX 1/0
;    FabricSpaceMapShard  (RCX=path) -> RAX=shard id or -1
;    FabricSpaceShardInfo (RCX=shard, RDX=&logical_base, R8=&size) -> EAX 1/0
;    FabricSpaceResolve   (RCX=logical, RDX=length) -> RAX=stable pointer
;    FabricSpaceAcquire   (RCX=logical, RDX=length, R8=&lease[2]) -> RAX=ptr
;    FabricSpaceRelease   (RCX=lease_id, RDX=generation) -> EAX 1/0
;    FabricSpaceRead      (RCX=logical, RDX=dst, R8=length) -> EAX 1/0
;    FabricSpaceTrim      -> RAX=bytes unmapped
;    FabricSpaceStats     (RCX=&stats[12]) -> EAX 1/0
;    FabricSpaceDestroy   -> EAX 1/0 (fails while range leases are pinned)
;
; No third-party dependencies. Uses Windows kernel32 APIs only.
; ============================================================================

option casemap:none

includelib kernel32.lib

EXTERN CreateFileW:PROC
EXTERN GetFileSizeEx:PROC
EXTERN CloseHandle:PROC
EXTERN CreateFileMappingW:PROC
EXTERN MapViewOfFile:PROC
EXTERN UnmapViewOfFile:PROC
EXTERN AcquireSRWLockExclusive:PROC
EXTERN ReleaseSRWLockExclusive:PROC
EXTERN VirtualAlloc:PROC
EXTERN VirtualFree:PROC
EXTERN FabricShardTableReadAt:PROC
EXTERN g_page_table_base:QWORD
EXTERN g_page_capacity:DWORD

PUBLIC FabricLeaseInit
PUBLIC FabricLeaseShutdown
PUBLIC FabricLeaseAcquire
PUBLIC FabricLeaseAcquireEx
PUBLIC FabricLeaseRelease
PUBLIC FabricLeaseEvict
PUBLIC FabricLeaseQuery
PUBLIC FabricSpaceInit
PUBLIC FabricSpaceMapShard
PUBLIC FabricSpaceShardInfo
PUBLIC FabricSpaceResolve
PUBLIC FabricSpaceAcquire
PUBLIC FabricSpaceRelease
PUBLIC FabricSpaceRead
PUBLIC FabricSpaceTrim
PUBLIC FabricSpaceStats
PUBLIC FabricSpaceWholeShardViews
PUBLIC FabricSpaceRejects
PUBLIC FabricSpaceForbidResolve
PUBLIC FabricSpaceDestroy

PAGE_MAX            EQU 65536
PAGE_EMPTY          EQU 0
PAGE_RESIDENT       EQU 2
P_ADDR              EQU 00h
P_OFF               EQU 08h
P_SLOT              EQU 10h
P_LEN               EQU 14h
P_STATE             EQU 18h
P_PIN               EQU 1Ch

FABRIC_CAPACITY     EQU 0000032000000000h
MAX_SHARDS          EQU 64
MAX_VIEWS           EQU 4096
GRANULE             EQU 10000h
READ_CHUNK          EQU 1000000h

S_FILE              EQU 00h
S_MAP               EQU 08h
S_VIEW              EQU 10h
S_SIZE              EQU 18h
S_BASE              EQU 20h

V_BASE              EQU 00h
V_OFF               EQU 08h
V_LEN               EQU 10h
V_SHARD             EQU 18h
V_PIN               EQU 20h
V_TICK              EQU 28h
V_GEN               EQU 30h

MEM_COMMIT_RESERVE  EQU 3000h
MEM_RELEASE         EQU 8000h
PAGE_READWRITE      EQU 4
PAGE_READONLY       EQU 2
FILE_MAP_READ       EQU 4

; Common frame: 8 pushes + 88h locals keeps rsp 16-byte aligned.
; [rsp+00h..1Fh] shadow, [rsp+20h..38h] outgoing args, [rsp+40h..] locals.
ENTERF MACRO
    push rbx
    .pushreg rbx
    push rbp
    .pushreg rbp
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
    sub rsp, 88h
    .allocstack 88h
    .endprolog
ENDM

LEAVEF MACRO
    add rsp, 88h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    ret
ENDM

; Caller's 5th argument after ENTERF: 88h + 8*8 + 8 + 20h = 0F0h
ARG5 EQU 0F0h

.data
ALIGN 8
g_lease_lock        QWORD 0
g_lease_budget      QWORD 0
g_lease_used        QWORD 0
g_lease_gen_next    QWORD 0

g_space_lock        QWORD 0
g_space_ready       QWORD 0
g_space_budget      QWORD 0
g_space_shards      QWORD 0
g_space_cursor      QWORD 0
g_space_mapped      QWORD 0
g_space_viewbytes   QWORD 0
g_space_peak        QWORD 0
g_space_views       QWORD 0
g_space_pins        QWORD 0
g_space_acquires    QWORD 0
g_space_hits        QWORD 0
g_space_evictions   QWORD 0
g_space_rejects     QWORD 0
g_space_readbytes   QWORD 0
g_space_noresolve   QWORD 0
g_space_tick        QWORD 0
g_space_gen         QWORD 0

.data?
ALIGN 8
g_lease_gen         QWORD PAGE_MAX DUP (?)
g_shards            BYTE (MAX_SHARDS * 64) DUP (?)
g_views             BYTE (MAX_VIEWS * 64) DUP (?)

.code

; ---------------------------------------------------------------------------
; Lease helpers. Caller holds g_lease_lock.
; ---------------------------------------------------------------------------

; RCX = page id -> RAX = entry or 0
LeaseEntry PROC
    xor eax, eax
    mov r10d, dword ptr g_page_capacity
    cmp rcx, r10
    jae le_out
    mov rax, qword ptr g_page_table_base
    test rax, rax
    jz le_out
    mov r10, rcx
    shl r10, 5
    add rax, r10
le_out:
    ret
LeaseEntry ENDP

; RCX = page id, RDX = entry. Frees an owned resident page.
LeaseDrop PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov rbx, rcx
    mov rsi, rdx
    mov rcx, qword ptr [rsi+P_ADDR]
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
    mov eax, dword ptr [rsi+P_LEN]
    add rax, 0FFFh
    and rax, -1000h
    sub qword ptr g_lease_used, rax
    xor eax, eax
    mov qword ptr [rsi], rax
    mov qword ptr [rsi+8], rax
    mov qword ptr [rsi+10h], rax
    mov qword ptr [rsi+18h], rax
    lea rcx, g_lease_gen
    mov qword ptr [rcx+rbx*8], rax
    add rsp, 28h
    pop rsi
    pop rbx
    ret
LeaseDrop ENDP

FabricLeaseInit PROC FRAME
    ENTERF
    mov rbx, rcx
    xor esi, esi
    test rbx, rbx
    jz fli_out
    lea rcx, g_lease_lock
    call AcquireSRWLockExclusive
    cmp qword ptr g_lease_budget, 0
    jne fli_unlock
    cmp qword ptr g_page_table_base, 0
    je fli_unlock
    mov qword ptr g_lease_budget, rbx
    mov qword ptr g_lease_used, 0
    mov esi, 1
fli_unlock:
    lea rcx, g_lease_lock
    call ReleaseSRWLockExclusive
fli_out:
    mov eax, esi
    LEAVEF
FabricLeaseInit ENDP

FabricLeaseShutdown PROC FRAME
    ENTERF
    lea rcx, g_lease_lock
    call AcquireSRWLockExclusive
    xor esi, esi
    cmp qword ptr g_lease_budget, 0
    je fls_ok
    mov r12d, dword ptr g_page_capacity
    lea r13, g_lease_gen
    xor ebx, ebx
fls_scan:
    cmp rbx, r12
    jae fls_drop
    cmp qword ptr [r13+rbx*8], 0
    je fls_scan_next
    mov rcx, rbx
    call LeaseEntry
    cmp dword ptr [rax+P_PIN], 0
    jne fls_unlock
fls_scan_next:
    inc rbx
    jmp fls_scan
fls_drop:
    xor ebx, ebx
fls_drop_loop:
    cmp rbx, r12
    jae fls_clear
    cmp qword ptr [r13+rbx*8], 0
    je fls_drop_next
    mov rcx, rbx
    call LeaseEntry
    mov rcx, rbx
    mov rdx, rax
    call LeaseDrop
fls_drop_next:
    inc rbx
    jmp fls_drop_loop
fls_clear:
    mov qword ptr g_lease_budget, 0
    mov qword ptr g_lease_used, 0
fls_ok:
    mov esi, 1
fls_unlock:
    lea rcx, g_lease_lock
    call ReleaseSRWLockExclusive
    mov eax, esi
    LEAVEF
FabricLeaseShutdown ENDP

FabricLeaseAcquireEx PROC FRAME
    ENTERF
    mov rbx, qword ptr [rsp+ARG5]
    test rbx, rbx
    jz flx_null
    mov qword ptr [rbx], 0
    call FabricLeaseAcquire
    mov qword ptr [rbx], rdx
    LEAVEF
flx_null:
    xor eax, eax
    LEAVEF
FabricLeaseAcquireEx ENDP

FabricLeaseAcquire PROC FRAME
    ENTERF
    mov r12d, ecx                   ; page id
    mov r13d, edx                   ; shard slot
    mov r14, r8                     ; offset
    mov r15d, r9d                   ; length
    xor edi, edi                    ; result addr
    xor ebp, ebp                    ; result gen
    test r15d, r15d
    jz fla_out

    lea rcx, g_lease_lock
    call AcquireSRWLockExclusive
    cmp qword ptr g_lease_budget, 0
    je fla_unlock
    mov rcx, r12
    call LeaseEntry
    test rax, rax
    jz fla_unlock
    mov rsi, rax

    cmp dword ptr [rsi+P_STATE], PAGE_RESIDENT
    je fla_resident
    cmp dword ptr [rsi+P_STATE], PAGE_EMPTY
    jne fla_unlock

    mov rbx, r15
    add rbx, 0FFFh
    and rbx, -1000h
    cmp rbx, qword ptr g_lease_budget
    ja fla_unlock

    mov qword ptr [rsp+48h], 0
fla_room:
    mov rax, qword ptr g_lease_used
    add rax, rbx
    cmp rax, qword ptr g_lease_budget
    jbe fla_alloc
    mov rcx, qword ptr [rsp+48h]
    mov eax, dword ptr g_page_capacity
    cmp rcx, rax
    jae fla_unlock
    inc qword ptr [rsp+48h]
    lea rdx, g_lease_gen
    cmp qword ptr [rdx+rcx*8], 0
    je fla_room
    mov qword ptr [rsp+50h], rcx
    call LeaseEntry
    cmp dword ptr [rax+P_PIN], 0
    jne fla_room
    mov rcx, qword ptr [rsp+50h]
    mov rdx, rax
    call LeaseDrop
    jmp fla_room

fla_alloc:
    xor ecx, ecx
    mov rdx, rbx
    mov r8d, MEM_COMMIT_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz fla_unlock
    mov rdi, rax

    mov rcx, r13
    mov rdx, r14
    mov r8, rdi
    mov r9, r15
    lea rax, [rsp+58h]
    mov qword ptr [rsp+20h], rax
    call FabricShardTableReadAt
    test eax, eax
    jnz fla_publish
    mov rcx, rdi
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
    xor edi, edi
    jmp fla_unlock

fla_publish:
    mov qword ptr [rsi+P_ADDR], rdi
    mov qword ptr [rsi+P_OFF], r14
    mov dword ptr [rsi+P_SLOT], r13d
    mov dword ptr [rsi+P_LEN], r15d
    mov dword ptr [rsi+P_STATE], PAGE_RESIDENT
    mov dword ptr [rsi+P_PIN], 1
    add qword ptr g_lease_used, rbx
    inc qword ptr g_lease_gen_next
    mov rbp, qword ptr g_lease_gen_next
    lea rax, g_lease_gen
    mov qword ptr [rax+r12*8], rbp
    jmp fla_unlock

fla_resident:
    lea rax, g_lease_gen
    mov rcx, qword ptr [rax+r12*8]
    test rcx, rcx
    jz fla_unlock
    cmp qword ptr [rsi+P_OFF], r14
    jne fla_unlock
    cmp dword ptr [rsi+P_SLOT], r13d
    jne fla_unlock
    cmp dword ptr [rsi+P_LEN], r15d
    jne fla_unlock
    inc dword ptr [rsi+P_PIN]
    mov rdi, qword ptr [rsi+P_ADDR]
    mov rbp, rcx

fla_unlock:
    lea rcx, g_lease_lock
    call ReleaseSRWLockExclusive
fla_out:
    mov rax, rdi
    mov rdx, rbp
    LEAVEF
FabricLeaseAcquire ENDP

FabricLeaseRelease PROC FRAME
    ENTERF
    mov r12d, ecx
    mov r13, rdx
    xor esi, esi
    test r13, r13
    jz flr_out
    lea rcx, g_lease_lock
    call AcquireSRWLockExclusive
    mov rcx, r12
    call LeaseEntry
    test rax, rax
    jz flr_unlock
    lea rcx, g_lease_gen
    cmp qword ptr [rcx+r12*8], r13
    jne flr_unlock
    cmp dword ptr [rax+P_STATE], PAGE_RESIDENT
    jne flr_unlock
    cmp dword ptr [rax+P_PIN], 0
    je flr_unlock
    dec dword ptr [rax+P_PIN]
    mov esi, 1
flr_unlock:
    lea rcx, g_lease_lock
    call ReleaseSRWLockExclusive
flr_out:
    mov eax, esi
    LEAVEF
FabricLeaseRelease ENDP

FabricLeaseEvict PROC FRAME
    ENTERF
    mov r12d, ecx
    mov r13, rdx
    xor esi, esi
    test r13, r13
    jz fle_out
    lea rcx, g_lease_lock
    call AcquireSRWLockExclusive
    mov rcx, r12
    call LeaseEntry
    test rax, rax
    jz fle_unlock
    lea rcx, g_lease_gen
    cmp qword ptr [rcx+r12*8], r13
    jne fle_unlock
    cmp dword ptr [rax+P_STATE], PAGE_RESIDENT
    jne fle_unlock
    cmp dword ptr [rax+P_PIN], 0
    jne fle_unlock
    mov rcx, r12
    mov rdx, rax
    call LeaseDrop
    mov esi, 1
fle_unlock:
    lea rcx, g_lease_lock
    call ReleaseSRWLockExclusive
fle_out:
    mov eax, esi
    LEAVEF
FabricLeaseEvict ENDP

FabricLeaseQuery PROC FRAME
    ENTERF
    mov r12d, ecx
    mov r13, rdx
    xor esi, esi
    test r13, r13
    jz flq_out
    lea rcx, g_lease_lock
    call AcquireSRWLockExclusive
    mov rcx, r12
    call LeaseEntry
    test rax, rax
    jz flq_unlock
    lea rcx, g_lease_gen
    mov rdx, qword ptr [rcx+r12*8]
    test rdx, rdx
    jz flq_unlock
    mov qword ptr [r13], rdx
    mov esi, 1
flq_unlock:
    lea rcx, g_lease_lock
    call ReleaseSRWLockExclusive
flq_out:
    mov eax, esi
    LEAVEF
FabricLeaseQuery ENDP

; ---------------------------------------------------------------------------
; FabricSpace helpers. Caller holds g_space_lock.
; ---------------------------------------------------------------------------

; RCX = logical, RDX = length -> RAX = shard record or 0, RDX = shard id,
; R8 = file offset
SpaceFind PROC
    xor eax, eax
    test rdx, rdx
    jz sf_out
    cmp qword ptr g_space_ready, 0
    je sf_out
    lea r9, g_shards
    xor r10d, r10d
sf_loop:
    cmp r10, qword ptr g_space_shards
    jae sf_out
    mov r8, rcx
    sub r8, qword ptr [r9+S_BASE]
    jb sf_out
    mov r11, qword ptr [r9+S_SIZE]
    cmp r8, r11
    jae sf_next
    sub r11, r8
    cmp rdx, r11
    ja sf_out
    mov rax, r9
    mov rdx, r10
    ret
sf_next:
    add r9, 64
    inc r10
    jmp sf_loop
sf_out:
    xor eax, eax
    ret
SpaceFind ENDP

; RCX = view record
ViewDrop PROC FRAME
    push rbx
    .pushreg rbx
    sub rsp, 20h
    .allocstack 20h
    .endprolog
    mov rbx, rcx
    mov rcx, qword ptr [rbx+V_BASE]
    call UnmapViewOfFile
    mov rax, qword ptr [rbx+V_LEN]
    sub qword ptr g_space_viewbytes, rax
    dec qword ptr g_space_views
    xor eax, eax
    mov qword ptr [rbx+V_BASE], rax
    mov qword ptr [rbx+V_LEN], rax
    mov qword ptr [rbx+V_PIN], rax
    mov qword ptr [rbx+V_GEN], rax
    add rsp, 20h
    pop rbx
    ret
ViewDrop ENDP

; -> RAX = bytes dropped, 0 if nothing evictable
ViewEvictLru PROC FRAME
    push rbx
    .pushreg rbx
    sub rsp, 20h
    .allocstack 20h
    .endprolog
    lea rcx, g_views
    xor edx, edx
    xor r8d, r8d
    mov r9, -1
vel_loop:
    cmp r8d, MAX_VIEWS
    jae vel_done
    cmp qword ptr [rcx+V_BASE], 0
    je vel_next
    cmp qword ptr [rcx+V_PIN], 0
    jne vel_next
    mov rax, qword ptr [rcx+V_TICK]
    cmp rax, r9
    jae vel_next
    mov r9, rax
    mov rdx, rcx
vel_next:
    add rcx, 64
    inc r8d
    jmp vel_loop
vel_done:
    xor ebx, ebx
    test rdx, rdx
    jz vel_out
    mov rbx, qword ptr [rdx+V_LEN]
    mov rcx, rdx
    call ViewDrop
    inc qword ptr g_space_evictions
vel_out:
    mov rax, rbx
    add rsp, 20h
    pop rbx
    ret
ViewEvictLru ENDP

FabricSpaceInit PROC FRAME
    ENTERF
    mov rbx, rcx
    xor esi, esi
    cmp rbx, GRANULE
    jb fsi_out
    lea rcx, g_space_lock
    call AcquireSRWLockExclusive
    cmp qword ptr g_space_ready, 0
    jne fsi_unlock
    mov qword ptr g_space_budget, rbx
    xor eax, eax
    mov qword ptr g_space_shards, rax
    mov qword ptr g_space_cursor, rax
    mov qword ptr g_space_mapped, rax
    mov qword ptr g_space_viewbytes, rax
    mov qword ptr g_space_peak, rax
    mov qword ptr g_space_views, rax
    mov qword ptr g_space_pins, rax
    mov qword ptr g_space_acquires, rax
    mov qword ptr g_space_hits, rax
    mov qword ptr g_space_evictions, rax
    mov qword ptr g_space_rejects, rax
    mov qword ptr g_space_readbytes, rax
    mov qword ptr g_space_noresolve, rax
    mov qword ptr g_space_ready, 1
    mov esi, 1
fsi_unlock:
    lea rcx, g_space_lock
    call ReleaseSRWLockExclusive
fsi_out:
    mov eax, esi
    LEAVEF
FabricSpaceInit ENDP

FabricSpaceMapShard PROC FRAME
    ENTERF
    mov r12, rcx
    mov rbp, -1
    test r12, r12
    jz fsm_out
    lea rcx, g_space_lock
    call AcquireSRWLockExclusive
    cmp qword ptr g_space_ready, 0
    je fsm_unlock
    mov r13, qword ptr g_space_shards
    cmp r13, MAX_SHARDS
    jae fsm_unlock
    mov rsi, r13
    shl rsi, 6
    lea rax, g_shards
    add rsi, rax

    mov rcx, r12
    mov edx, 80000000h
    mov r8d, 1
    xor r9d, r9d
    mov qword ptr [rsp+20h], 3
    mov qword ptr [rsp+28h], 80h
    mov qword ptr [rsp+30h], 0
    call CreateFileW
    cmp rax, -1
    je fsm_unlock
    mov rbx, rax

    mov rcx, rbx
    lea rdx, [rsp+40h]
    call GetFileSizeEx
    test eax, eax
    jz fsm_close_file
    mov r14, qword ptr [rsp+40h]
    test r14, r14
    jz fsm_close_file
    mov r15, qword ptr g_space_cursor
    mov rax, FABRIC_CAPACITY
    sub rax, r15
    cmp r14, rax
    ja fsm_close_file

    mov rcx, rbx
    xor edx, edx
    mov r8d, PAGE_READONLY
    xor r9d, r9d
    mov qword ptr [rsp+20h], 0
    mov qword ptr [rsp+28h], 0
    call CreateFileMappingW
    test rax, rax
    jz fsm_close_file
    mov rdi, rax

    ; The whole-shard view is created on the first FabricSpaceResolve, so
    ; registering a shard commits no page tables for its full size.
    xor eax, eax

    mov qword ptr [rsi+S_FILE], rbx
    mov qword ptr [rsi+S_MAP], rdi
    mov qword ptr [rsi+S_VIEW], rax
    mov qword ptr [rsi+S_SIZE], r14
    mov qword ptr [rsi+S_BASE], r15
    add r15, r14
    add r15, GRANULE - 1
    and r15, -GRANULE
    mov qword ptr g_space_cursor, r15
    add qword ptr g_space_mapped, r14
    inc qword ptr g_space_shards
    mov rbp, r13
    jmp fsm_unlock

fsm_close_file:
    mov rcx, rbx
    call CloseHandle
fsm_unlock:
    lea rcx, g_space_lock
    call ReleaseSRWLockExclusive
fsm_out:
    mov rax, rbp
    LEAVEF
FabricSpaceMapShard ENDP

FabricSpaceShardInfo PROC FRAME
    ENTERF
    mov r12, rcx
    mov r13, rdx
    mov r14, r8
    xor esi, esi
    lea rcx, g_space_lock
    call AcquireSRWLockExclusive
    cmp qword ptr g_space_ready, 0
    je fss_unlock
    cmp r12, qword ptr g_space_shards
    jae fss_unlock
    shl r12, 6
    lea rax, g_shards
    add rax, r12
    test r13, r13
    jz fss_size
    mov rcx, qword ptr [rax+S_BASE]
    mov qword ptr [r13], rcx
fss_size:
    test r14, r14
    jz fss_ok
    mov rcx, qword ptr [rax+S_SIZE]
    mov qword ptr [r14], rcx
fss_ok:
    mov esi, 1
fss_unlock:
    lea rcx, g_space_lock
    call ReleaseSRWLockExclusive
    mov eax, esi
    LEAVEF
FabricSpaceShardInfo ENDP

FabricSpaceResolve PROC FRAME
    ENTERF
    mov r12, rcx
    mov r13, rdx
    lea rcx, g_space_lock
    call AcquireSRWLockExclusive
    mov rcx, r12
    mov rdx, r13
    call SpaceFind
    xor esi, esi
    test rax, rax
    jz fsr_unlock
    mov rbx, rax
    mov r14, r8
    cmp qword ptr g_space_noresolve, 0
    jne fsr_unlock
    mov rsi, qword ptr [rbx+S_VIEW]
    test rsi, rsi
    jnz fsr_have
    mov rcx, qword ptr [rbx+S_MAP]
    mov edx, FILE_MAP_READ
    xor r8d, r8d
    xor r9d, r9d
    mov qword ptr [rsp+20h], 0
    call MapViewOfFile
    mov rsi, rax
    test rsi, rsi
    jz fsr_unlock
    mov qword ptr [rbx+S_VIEW], rsi
fsr_have:
    add rsi, r14
fsr_unlock:
    lea rcx, g_space_lock
    call ReleaseSRWLockExclusive
    mov rax, rsi
    LEAVEF
FabricSpaceResolve ENDP

FabricSpaceAcquire PROC FRAME
    ENTERF
    mov r12, rcx
    mov r13, rdx
    mov r14, r8
    xor edi, edi
    test r14, r14
    jz fsa_out
    mov qword ptr [r14], 0
    mov qword ptr [r14+8], 0
    lea rcx, g_space_lock
    call AcquireSRWLockExclusive
    mov rcx, r12
    mov rdx, r13
    call SpaceFind
    test rax, rax
    jz fsa_unlock
    mov rsi, rax                    ; shard record
    mov r15, rdx                    ; shard id
    mov rbp, r8                     ; file offset
    mov rbx, rbp
    and rbx, -GRANULE               ; aligned offset
    sub rbp, rbx                    ; delta
    add r13, rbp                    ; view length
    inc qword ptr g_space_acquires
    inc qword ptr g_space_tick

    lea r12, g_views
    xor ecx, ecx
fsa_find:
    cmp ecx, MAX_VIEWS
    jae fsa_new
    cmp qword ptr [r12+V_BASE], 0
    je fsa_find_next
    cmp qword ptr [r12+V_SHARD], r15
    jne fsa_find_next
    cmp qword ptr [r12+V_OFF], rbx
    jne fsa_find_next
    cmp qword ptr [r12+V_LEN], r13
    jb fsa_find_next
    inc qword ptr g_space_hits
    jmp fsa_pin
fsa_find_next:
    add r12, 64
    inc ecx
    jmp fsa_find

fsa_new:
    cmp r13, qword ptr g_space_budget
    ja fsa_reject
fsa_room:
    mov rax, qword ptr g_space_viewbytes
    add rax, r13
    cmp rax, qword ptr g_space_budget
    ja fsa_evict
    cmp qword ptr g_space_views, MAX_VIEWS
    jb fsa_slot
fsa_evict:
    call ViewEvictLru
    test rax, rax
    jz fsa_reject
    jmp fsa_room

fsa_slot:
    lea r12, g_views
fsa_slot_loop:
    cmp qword ptr [r12+V_BASE], 0
    je fsa_map
    add r12, 64
    jmp fsa_slot_loop

fsa_map:
    mov rcx, qword ptr [rsi+S_MAP]
    mov edx, FILE_MAP_READ
    mov r8, rbx
    shr r8, 32
    mov r9d, ebx
    mov qword ptr [rsp+20h], r13
    call MapViewOfFile
    test rax, rax
    jz fsa_reject
    mov qword ptr [r12+V_BASE], rax
    mov qword ptr [r12+V_OFF], rbx
    mov qword ptr [r12+V_LEN], r13
    mov qword ptr [r12+V_SHARD], r15
    mov qword ptr [r12+V_PIN], 0
    inc qword ptr g_space_gen
    mov rax, qword ptr g_space_gen
    mov qword ptr [r12+V_GEN], rax
    inc qword ptr g_space_views
    add qword ptr g_space_viewbytes, r13
    mov rax, qword ptr g_space_viewbytes
    cmp rax, qword ptr g_space_peak
    jbe fsa_pin
    mov qword ptr g_space_peak, rax

fsa_pin:
    inc qword ptr [r12+V_PIN]
    inc qword ptr g_space_pins
    mov rax, qword ptr g_space_tick
    mov qword ptr [r12+V_TICK], rax
    mov rdi, qword ptr [r12+V_BASE]
    add rdi, rbp
    mov rax, r12
    lea rcx, g_views
    sub rax, rcx
    shr rax, 6
    mov qword ptr [r14], rax
    mov rax, qword ptr [r12+V_GEN]
    mov qword ptr [r14+8], rax
    jmp fsa_unlock

fsa_reject:
    inc qword ptr g_space_rejects
fsa_unlock:
    lea rcx, g_space_lock
    call ReleaseSRWLockExclusive
fsa_out:
    mov rax, rdi
    LEAVEF
FabricSpaceAcquire ENDP

FabricSpaceRelease PROC FRAME
    ENTERF
    mov r12, rcx
    mov r13, rdx
    xor esi, esi
    cmp r12, MAX_VIEWS
    jae fsl_out
    test r13, r13
    jz fsl_out
    lea rcx, g_space_lock
    call AcquireSRWLockExclusive
    shl r12, 6
    lea rax, g_views
    add rax, r12
    cmp qword ptr [rax+V_BASE], 0
    je fsl_unlock
    cmp qword ptr [rax+V_GEN], r13
    jne fsl_unlock
    cmp qword ptr [rax+V_PIN], 0
    je fsl_unlock
    dec qword ptr [rax+V_PIN]
    dec qword ptr g_space_pins
    mov esi, 1
fsl_unlock:
    lea rcx, g_space_lock
    call ReleaseSRWLockExclusive
fsl_out:
    mov eax, esi
    LEAVEF
FabricSpaceRelease ENDP

FabricSpaceRead PROC FRAME
    ENTERF
    mov r12, rcx                    ; logical
    mov r13, rdx                    ; dst
    mov r14, r8                     ; remaining
    xor ebp, ebp
    test r13, r13
    jz fsd_out
    test r14, r14
    jz fsd_out
    ; Validate the whole range once so a read never spans two shards.
    lea rcx, g_space_lock
    call AcquireSRWLockExclusive
    mov rcx, r12
    mov rdx, r14
    call SpaceFind
    mov rbx, rax
    lea rcx, g_space_lock
    call ReleaseSRWLockExclusive
    test rbx, rbx
    jz fsd_out

    mov r15, qword ptr g_space_budget
    cmp r15, READ_CHUNK
    jbe fsd_chunk
    mov r15, READ_CHUNK
fsd_chunk:
    and r15, -GRANULE
fsd_loop:
    test r14, r14
    jz fsd_out_ok
    ; Shards start on granule boundaries, so the logical slack equals the
    ; file slack. Keep each view within r15 bytes.
    mov rax, r12
    and rax, GRANULE - 1
    mov rbx, r15
    sub rbx, rax
    cmp rbx, r14
    jbe fsd_have
    mov rbx, r14
fsd_have:
    mov rcx, r12
    mov rdx, rbx
    lea r8, [rsp+40h]
    call FabricSpaceAcquire
    test rax, rax
    jz fsd_out
    mov rsi, rax
    mov rdi, r13
    mov rcx, rbx
    rep movsb
    mov rcx, qword ptr [rsp+40h]
    mov rdx, qword ptr [rsp+48h]
    call FabricSpaceRelease
    lock add qword ptr g_space_readbytes, rbx
    add r12, rbx
    add r13, rbx
    sub r14, rbx
    jmp fsd_loop
fsd_out_ok:
    mov ebp, 1
fsd_out:
    mov eax, ebp
    LEAVEF
FabricSpaceRead ENDP

FabricSpaceTrim PROC FRAME
    ENTERF
    xor edi, edi
    lea rcx, g_space_lock
    call AcquireSRWLockExclusive
    lea rbx, g_views
    xor esi, esi
fst_loop:
    cmp esi, MAX_VIEWS
    jae fst_unlock
    cmp qword ptr [rbx+V_BASE], 0
    je fst_next
    cmp qword ptr [rbx+V_PIN], 0
    jne fst_next
    add rdi, qword ptr [rbx+V_LEN]
    mov rcx, rbx
    call ViewDrop
fst_next:
    add rbx, 64
    inc esi
    jmp fst_loop
fst_unlock:
    lea rcx, g_space_lock
    call ReleaseSRWLockExclusive
    mov rax, rdi
    LEAVEF
FabricSpaceTrim ENDP

FabricSpaceStats PROC FRAME
    ENTERF
    mov rbx, rcx
    xor esi, esi
    test rbx, rbx
    jz fsx_out
    lea rcx, g_space_lock
    call AcquireSRWLockExclusive
    mov rax, FABRIC_CAPACITY
    mov qword ptr [rbx+00h], rax
    mov rax, qword ptr g_space_budget
    mov qword ptr [rbx+08h], rax
    mov rax, qword ptr g_space_shards
    mov qword ptr [rbx+10h], rax
    mov rax, qword ptr g_space_mapped
    mov qword ptr [rbx+18h], rax
    mov rax, qword ptr g_space_viewbytes
    mov qword ptr [rbx+20h], rax
    mov rax, qword ptr g_space_peak
    mov qword ptr [rbx+28h], rax
    mov rax, qword ptr g_space_views
    mov qword ptr [rbx+30h], rax
    mov rax, qword ptr g_space_pins
    mov qword ptr [rbx+38h], rax
    mov rax, qword ptr g_space_acquires
    mov qword ptr [rbx+40h], rax
    mov rax, qword ptr g_space_hits
    mov qword ptr [rbx+48h], rax
    mov rax, qword ptr g_space_evictions
    mov qword ptr [rbx+50h], rax
    mov rax, qword ptr g_space_readbytes
    mov qword ptr [rbx+58h], rax
    mov esi, 1
    lea rcx, g_space_lock
    call ReleaseSRWLockExclusive
fsx_out:
    mov eax, esi
    LEAVEF
FabricSpaceStats ENDP

; Counts shards that currently hold a whole-shard view.
FabricSpaceWholeShardViews PROC FRAME
    ENTERF
    lea rcx, g_space_lock
    call AcquireSRWLockExclusive
    xor edi, edi
    lea rbx, g_shards
    xor esi, esi
fsw_loop:
    cmp rsi, qword ptr g_space_shards
    jae fsw_done
    cmp qword ptr [rbx+S_VIEW], 0
    je fsw_next
    inc rdi
fsw_next:
    add rbx, 64
    inc rsi
    jmp fsw_loop
fsw_done:
    lea rcx, g_space_lock
    call ReleaseSRWLockExclusive
    mov rax, rdi
    LEAVEF
FabricSpaceWholeShardViews ENDP

FabricSpaceRejects PROC FRAME
    ENTERF
    lea rcx, g_space_lock
    call AcquireSRWLockExclusive
    mov rdi, qword ptr g_space_rejects
    lea rcx, g_space_lock
    call ReleaseSRWLockExclusive
    mov rax, rdi
    LEAVEF
FabricSpaceRejects ENDP

; Refuses every later FabricSpaceResolve until the space is reinitialized.
; Fails if a whole-shard view already exists.
FabricSpaceForbidResolve PROC FRAME
    ENTERF
    lea rcx, g_space_lock
    call AcquireSRWLockExclusive
    xor edi, edi
    cmp qword ptr g_space_ready, 0
    je fsf_out
    lea rbx, g_shards
    xor esi, esi
fsf_loop:
    cmp rsi, qword ptr g_space_shards
    jae fsf_set
    cmp qword ptr [rbx+S_VIEW], 0
    jne fsf_out
    add rbx, 64
    inc rsi
    jmp fsf_loop
fsf_set:
    mov qword ptr g_space_noresolve, 1
    mov edi, 1
fsf_out:
    lea rcx, g_space_lock
    call ReleaseSRWLockExclusive
    mov eax, edi
    LEAVEF
FabricSpaceForbidResolve ENDP

FabricSpaceDestroy PROC FRAME
    ENTERF
    xor edi, edi
    lea rcx, g_space_lock
    call AcquireSRWLockExclusive
    cmp qword ptr g_space_ready, 0
    je fsz_ok
    cmp qword ptr g_space_pins, 0
    jne fsz_unlock
    lea rbx, g_views
    xor esi, esi
fsz_views:
    cmp esi, MAX_VIEWS
    jae fsz_shards
    cmp qword ptr [rbx+V_BASE], 0
    je fsz_vnext
    mov rcx, rbx
    call ViewDrop
fsz_vnext:
    add rbx, 64
    inc esi
    jmp fsz_views
fsz_shards:
    lea rbx, g_shards
    xor esi, esi
fsz_sloop:
    cmp rsi, qword ptr g_space_shards
    jae fsz_clear
    mov rcx, qword ptr [rbx+S_VIEW]
    test rcx, rcx
    jz fsz_noview
    call UnmapViewOfFile
fsz_noview:
    mov rcx, qword ptr [rbx+S_MAP]
    call CloseHandle
    mov rcx, qword ptr [rbx+S_FILE]
    call CloseHandle
    xor eax, eax
    mov qword ptr [rbx+S_FILE], rax
    mov qword ptr [rbx+S_MAP], rax
    mov qword ptr [rbx+S_VIEW], rax
    mov qword ptr [rbx+S_SIZE], rax
    mov qword ptr [rbx+S_BASE], rax
    add rbx, 64
    inc rsi
    jmp fsz_sloop
fsz_clear:
    xor eax, eax
    mov qword ptr g_space_ready, rax
    mov qword ptr g_space_shards, rax
    mov qword ptr g_space_cursor, rax
    mov qword ptr g_space_mapped, rax
    mov qword ptr g_space_budget, rax
fsz_ok:
    mov edi, 1
fsz_unlock:
    lea rcx, g_space_lock
    call ReleaseSRWLockExclusive
    mov eax, edi
    LEAVEF
FabricSpaceDestroy ENDP

END
