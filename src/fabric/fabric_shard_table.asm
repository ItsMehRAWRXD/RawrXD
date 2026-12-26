; ============================================================================
; fabric_shard_table.asm — Multi-Shard Table (Native x64 MASM)
; ============================================================================
; Repaired in place:
;   - Uses fabric_constants.inc & fabric_layout.inc (256 slots, 64B SHARD_RECORD)
;   - Fixes unsynchronized slot scan/publication race via g_ShardTableLock
;   - Fixes 16-byte stack misalignment in FabricShardTableReadAt
;   - Replaces invalid OVERLAPPED ReadFile on non-overlapped handles with
;     synchronous SetFilePointerEx + ReadFile under per-slot SRW lock
;   - Validates exact bytes_read == length
;   - Zero CRT dependencies (kernel32.lib only)
; ============================================================================

OPTION CASEMAP:NONE

INCLUDE fabric_constants.inc
INCLUDE fabric_layout.inc

EXTERN CreateFileW:PROC
EXTERN GetFileSizeEx:PROC
EXTERN SetFilePointerEx:PROC
EXTERN ReadFile:PROC
EXTERN CloseHandle:PROC
EXTERN AcquireSRWLockExclusive:PROC
EXTERN ReleaseSRWLockExclusive:PROC

includelib kernel32.lib

PUBLIC FabricShardTableInit
PUBLIC FabricShardTableOpen
PUBLIC FabricShardTableReadAt
PUBLIC FabricShardTableClose
PUBLIC FabricShardTableGetSize
PUBLIC FabricShardTableShutdown
PUBLIC FabricShardTableDumpSlot
PUBLIC g_shard_table_base
PUBLIC g_shard_table_count
PUBLIC g_fabric_open_stage_f1d4
PUBLIC g_fabric_last_bytes_read
PUBLIC g_fabric_last_ctx
PUBLIC g_fabric_last_rax

.data
ALIGN 8
g_ShardTableReady           QWORD 0
g_ShardTableLock            QWORD 0
g_shard_table_base          QWORD 0
g_shard_table_count         QWORD 0
g_fabric_open_stage_f1d4    QWORD 0
g_fabric_last_bytes_read    QWORD 0
g_fabric_last_ctx           QWORD 0
g_fabric_last_rax           QWORD 0

.data?
ALIGN 64
g_ShardTable                BYTE (FABRIC_MAX_SHARDS * SHARD_RECORD_SIZE) DUP(?)

.code

FabricShardTableInit PROC FRAME
    push rdi
    .pushreg rdi
    sub rsp, 20h
    .allocstack 20h
    .endprolog

    lea rcx, [g_ShardTableLock]
    call AcquireSRWLockExclusive

    lea rdi, [g_ShardTable]
    mov qword ptr [g_shard_table_base], rdi
    mov qword ptr [g_shard_table_count], FABRIC_MAX_SHARDS
    mov rcx, (FABRIC_MAX_SHARDS * SHARD_RECORD_SIZE) / 8
    xor eax, eax
    cld
    rep stosq

    lea rdx, [g_ShardTable]
    mov ecx, FABRIC_MAX_SHARDS
fsti_loop:
    mov qword ptr [rdx + SHARD_HND_OFFSET], INVALID_HANDLE_VALUE
    add rdx, SHARD_RECORD_SIZE
    dec ecx
    jnz fsti_loop

    mov qword ptr [g_ShardTableReady], 1

    lea rcx, [g_ShardTableLock]
    call ReleaseSRWLockExclusive

    mov eax, 1
    add rsp, 20h
    pop rdi
    ret
FabricShardTableInit ENDP

FabricShardTableOpen PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp, 50h
    .allocstack 50h
    .endprolog

    mov qword ptr [g_fabric_open_stage_f1d4], 1
    cmp qword ptr [g_ShardTableReady], 0
    je  fsto_fail
    test rcx, rcx
    jz  fsto_fail

    mov edx, GENERIC_READ
    mov r8d, FILE_SHARE_READ
    xor r9d, r9d
    mov dword ptr [rsp+20h], OPEN_EXISTING
    mov dword ptr [rsp+28h], FILE_ATTRIBUTE_NORMAL
    mov qword ptr [rsp+30h], 0
    call CreateFileW
    cmp rax, INVALID_HANDLE_VALUE
    je  fsto_fail
    mov rsi, rax

    mov rcx, rsi
    lea rdx, [rsp+40h]
    call GetFileSizeEx
    test eax, eax
    jz  fsto_close_fail
    mov rdi, qword ptr [rsp+40h]

    lea rcx, [g_ShardTableLock]
    call AcquireSRWLockExclusive

    xor ebx, ebx
    lea r8, [g_ShardTable]
fsto_scan:
    cmp ebx, FABRIC_MAX_SHARDS
    jae fsto_unlock_close_fail
    cmp qword ptr [r8 + SHARD_STATE_OFFSET], SLOT_FREE
    je  fsto_claim
    add r8, SHARD_RECORD_SIZE
    inc ebx
    jmp fsto_scan

fsto_claim:
    mov qword ptr [r8 + SHARD_HND_OFFSET], rsi
    mov qword ptr [r8 + SHARD_SIZE_OFFSET], rdi
    inc qword ptr [r8 + SHARD_GEN_OFFSET]
    mov qword ptr [r8 + SHARD_LOCK_OFFSET], 0
    mov qword ptr [r8 + SHARD_STATE_OFFSET], SLOT_OPEN
    mov qword ptr [g_fabric_open_stage_f1d4], 3

    lea rcx, [g_ShardTableLock]
    call ReleaseSRWLockExclusive

    mov eax, ebx
    add rsp, 50h
    pop rdi
    pop rsi
    pop rbx
    ret

fsto_unlock_close_fail:
    lea rcx, [g_ShardTableLock]
    call ReleaseSRWLockExclusive
fsto_close_fail:
    mov rcx, rsi
    call CloseHandle
fsto_fail:
    mov rax, -1
    add rsp, 50h
    pop rdi
    pop rsi
    pop rbx
    ret
FabricShardTableOpen ENDP

FabricShardTableReadAt PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    sub rsp, 48h
    .allocstack 48h
    .endprolog

    mov r12, qword ptr [rsp+90h]
    test r12, r12
    jz  fstr_no_zero
    mov qword ptr [r12], 0
fstr_no_zero:

    cmp qword ptr [g_ShardTableReady], 0
    je  fstr_fail
    cmp rcx, 0
    jl  fstr_fail
    cmp rcx, FABRIC_MAX_SHARDS
    jae fstr_fail
    test r8, r8
    jz  fstr_fail
    test r9d, r9d
    jz  fstr_zero_len

    mov rsi, rdx
    mov rdi, r8
    mov dword ptr [rsp+38h], r9d
    mov dword ptr [rsp+3Ch], 0

    mov rax, rcx
    shl rax, SHARD_RECORD_SHIFT
    lea rbx, [g_ShardTable]
    add rbx, rax

    lea rcx, [rbx + SHARD_LOCK_OFFSET]
    call AcquireSRWLockExclusive

    cmp qword ptr [rbx + SHARD_STATE_OFFSET], SLOT_OPEN
    jne fstr_unlock_fail
    mov rcx, qword ptr [rbx + SHARD_HND_OFFSET]
    cmp rcx, INVALID_HANDLE_VALUE
    je  fstr_unlock_fail

    mov edx, dword ptr [rsp+38h]
    mov rax, rsi
    add rax, rdx
    jc  fstr_unlock_fail
    cmp rax, qword ptr [rbx + SHARD_SIZE_OFFSET]
    ja  fstr_unlock_fail

    mov rdx, rsi
    xor r8d, r8d
    mov r9d, FILE_BEGIN
    call SetFilePointerEx
    test eax, eax
    jz  fstr_unlock_fail

    mov rcx, qword ptr [rbx + SHARD_HND_OFFSET]
    mov rdx, rdi
    mov r8d, dword ptr [rsp+38h]
    lea r9, [rsp+3Ch]
    mov qword ptr [rsp+20h], 0
    call ReadFile
    test eax, eax
    jz  fstr_unlock_fail

    mov eax, dword ptr [rsp+3Ch]
    mov qword ptr [g_fabric_last_bytes_read], rax
    test r12, r12
    jz  fstr_chk_len
    mov qword ptr [r12], rax
fstr_chk_len:
    cmp eax, dword ptr [rsp+38h]
    jne fstr_unlock_fail

    lea rcx, [rbx + SHARD_LOCK_OFFSET]
    call ReleaseSRWLockExclusive

    mov eax, 1
    add rsp, 48h
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

fstr_zero_len:
    mov eax, 1
    add rsp, 48h
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

fstr_unlock_fail:
    lea rcx, [rbx + SHARD_LOCK_OFFSET]
    call ReleaseSRWLockExclusive
fstr_fail:
    xor eax, eax
    add rsp, 48h
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
FabricShardTableReadAt ENDP

FabricShardTableClose PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    cmp qword ptr [g_ShardTableReady], 0
    je  fstc_fail
    cmp rcx, 0
    jl  fstc_fail
    cmp rcx, FABRIC_MAX_SHARDS
    jae fstc_fail

    mov rax, rcx
    shl rax, SHARD_RECORD_SHIFT
    lea rbx, [g_ShardTable]
    add rbx, rax

    lea rcx, [rbx + SHARD_LOCK_OFFSET]
    call AcquireSRWLockExclusive

    cmp qword ptr [rbx + SHARD_STATE_OFFSET], SLOT_OPEN
    jne fstc_unlock_fail
    mov rsi, qword ptr [rbx + SHARD_HND_OFFSET]
    mov qword ptr [rbx + SHARD_HND_OFFSET], INVALID_HANDLE_VALUE
    mov qword ptr [rbx + SHARD_SIZE_OFFSET], 0
    mov qword ptr [rbx + SHARD_STATE_OFFSET], SLOT_FREE

    lea rcx, [rbx + SHARD_LOCK_OFFSET]
    call ReleaseSRWLockExclusive

    cmp rsi, INVALID_HANDLE_VALUE
    je  fstc_ok
    mov rcx, rsi
    call CloseHandle
fstc_ok:
    mov eax, 1
    add rsp, 28h
    pop rsi
    pop rbx
    ret

fstc_unlock_fail:
    lea rcx, [rbx + SHARD_LOCK_OFFSET]
    call ReleaseSRWLockExclusive
fstc_fail:
    xor eax, eax
    add rsp, 28h
    pop rsi
    pop rbx
    ret
FabricShardTableClose ENDP

FabricShardTableGetSize PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    cmp qword ptr [g_ShardTableReady], 0
    je  fstg_fail
    test rdx, rdx
    jz  fstg_fail
    cmp rcx, 0
    jl  fstg_fail
    cmp rcx, FABRIC_MAX_SHARDS
    jae fstg_fail

    mov rsi, rdx
    mov rax, rcx
    shl rax, SHARD_RECORD_SHIFT
    lea rbx, [g_ShardTable]
    add rbx, rax

    lea rcx, [rbx + SHARD_LOCK_OFFSET]
    call AcquireSRWLockExclusive

    cmp qword ptr [rbx + SHARD_STATE_OFFSET], SLOT_OPEN
    jne fstg_unlock_fail
    mov rax, qword ptr [rbx + SHARD_SIZE_OFFSET]
    mov qword ptr [rsi], rax

    lea rcx, [rbx + SHARD_LOCK_OFFSET]
    call ReleaseSRWLockExclusive
    mov eax, 1
    add rsp, 28h
    pop rsi
    pop rbx
    ret

fstg_unlock_fail:
    lea rcx, [rbx + SHARD_LOCK_OFFSET]
    call ReleaseSRWLockExclusive
fstg_fail:
    xor eax, eax
    add rsp, 28h
    pop rsi
    pop rbx
    ret
FabricShardTableGetSize ENDP

FabricShardTableShutdown PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    cmp qword ptr [g_ShardTableReady], 0
    je  fsts_ok

    xor ebx, ebx
fsts_loop:
    cmp ebx, FABRIC_MAX_SHARDS
    jae fsts_done
    mov ecx, ebx
    call FabricShardTableClose
    inc ebx
    jmp fsts_loop

fsts_done:
    mov qword ptr [g_ShardTableReady], 0
fsts_ok:
    mov eax, 1
    add rsp, 28h
    pop rsi
    pop rbx
    ret
FabricShardTableShutdown ENDP

FabricShardTableDumpSlot PROC
    cmp qword ptr [g_ShardTableReady], 0
    je  fstd_fail
    test rdx, rdx
    jz  fstd_fail
    cmp rcx, 0
    jl  fstd_fail
    cmp rcx, FABRIC_MAX_SHARDS
    jae fstd_fail

    mov rax, rcx
    shl rax, SHARD_RECORD_SHIFT
    lea r8, [g_ShardTable]
    add r8, rax

    mov r9, qword ptr [r8+00h]
    mov qword ptr [rdx+00h], r9
    mov r9, qword ptr [r8+08h]
    mov qword ptr [rdx+08h], r9
    mov r9, qword ptr [r8+10h]
    mov qword ptr [rdx+10h], r9
    mov r9, qword ptr [r8+18h]
    mov qword ptr [rdx+18h], r9
    mov r9, qword ptr [r8+20h]
    mov qword ptr [rdx+20h], r9
    mov r9, qword ptr [r8+28h]
    mov qword ptr [rdx+28h], r9
    mov r9, qword ptr [r8+30h]
    mov qword ptr [rdx+30h], r9
    mov r9, qword ptr [r8+38h]
    mov qword ptr [rdx+38h], r9
    mov eax, 1
    ret
fstd_fail:
    xor eax, eax
    ret
FabricShardTableDumpSlot ENDP

END
