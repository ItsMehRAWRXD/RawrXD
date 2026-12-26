; ============================================================================
; RawrXD Fabric Shard Table — Multi-Shard Storage
; Target: Windows x64 / MASM ml64
;
; Replaces the single-global-handle design of fabric_core.asm with a bounded
; table of independently managed shards. Each shard owns:
;   - its own Windows file handle
;   - its own file size
;   - its own SRW lock (no global lock contention)
;   - a generation number (detects stale references after close/reopen)
;
; Public:
;   FabricShardTableInit
;   FabricShardTableOpen     (allocates a slot, opens a shard, returns slot id)
;   FabricShardTableReadAt   (reads a precise range from a shard slot)
;   FabricShardTableClose    (closes a shard slot, frees it)
;   FabricShardTableGetSize  (returns a shard's current size)
;   FabricShardTableShutdown (closes all open shards, resets table)
;
; Constants:
;   FABRIC_MAX_SHARDS = 64
;
; No third-party dependencies. Uses Windows kernel32 APIs only.
; ============================================================================

option casemap:none

includelib kernel32.lib

EXTERN CreateFileW:PROC
EXTERN GetFileSizeEx:PROC
EXTERN ReadFile:PROC
EXTERN SetFilePointerEx:PROC
EXTERN CloseHandle:PROC
EXTERN AcquireSRWLockExclusive:PROC
EXTERN ReleaseSRWLockExclusive:PROC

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

; ---------------------------------------------------------------------------
; Constants
; ---------------------------------------------------------------------------

FABRIC_MAX_SHARDS          EQU 64
GENERIC_READ               EQU 80000000h
FILE_SHARE_READ            EQU 00000001h
OPEN_EXISTING              EQU 00000003h
FILE_ATTRIBUTE_NORMAL      EQU 00000080h
INVALID_HANDLE_VALUE       EQU -1

; Slot state
SLOT_FREE                  EQU 0
SLOT_OPEN                  EQU 1

; Shard record layout (64 bytes per slot):
;   +00h  QWORD handle            (INVALID_HANDLE_VALUE if free)
;   +08h  QWORD size              (file size in bytes)
;   +10h  QWORD generation        (incremented on each open/close cycle)
;   +18h  QWORD state             (SLOT_FREE or SLOT_OPEN)
;   +20h  QWORD lock              (SRW lock, zero-initialized)
;   +28h..+3Fh reserved/padding

SHARD_RECORD_SIZE          EQU 64
SHARD_HND_OFFSET           EQU 0
SHARD_SIZE_OFFSET          EQU 8
SHARD_GEN_OFFSET           EQU 16
SHARD_STATE_OFFSET         EQU 24
SHARD_LOCK_OFFSET          EQU 32

; ---------------------------------------------------------------------------
; Global state
; ---------------------------------------------------------------------------

.data

ALIGN 8

; Shard table: FABRIC_MAX_SHARDS * SHARD_RECORD_SIZE bytes, zero-initialized
g_ShardTable        BYTE (FABRIC_MAX_SHARDS * SHARD_RECORD_SIZE) DUP (0)

; Table initialized flag
g_ShardTableReady   QWORD 0

; Global shard table base and slot count (published to C++ test harness)
g_shard_table_base  QWORD 0
g_shard_table_count QWORD 0
g_fabric_open_stage_f1d4 QWORD 0

; Diagnostic: last bytes_read value written by FabricShardTableReadAt
g_fabric_last_bytes_read QWORD 0
g_fabric_last_ctx QWORD 0
g_fabric_last_rax QWORD 0

.code

; ============================================================================
; FabricShardTableInit
;
; Marks the shard table as ready for use. All slots are zero-initialized by
; the data section, so no per-slot work is needed here.
;
; EAX = 1 success
; ============================================================================

FabricShardTableInit PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    mov rax, 1
    mov g_ShardTableReady, rax

    lea rax, g_ShardTable
    mov qword ptr [g_shard_table_base], rax
    mov eax, FABRIC_MAX_SHARDS
    mov qword ptr [g_shard_table_count], rax

    mov eax, 1
    add rsp, 28h
    ret
FabricShardTableInit ENDP

; ============================================================================
; FabricShardTableOpen
;
; RCX = pointer to null-terminated UTF-16 shard path
;
; Returns:
;   RAX = slot index (0..FABRIC_MAX_SHARDS-1) on success
;   RAX = -1 (0FFFFFFFFFFFFFFFFh) on failure
;
; Stack layout (sub rsp, 60h):
;   [rsp+20h] = CreateFileW arg5  (OPEN_EXISTING)
;   [rsp+28h] = CreateFileW arg6  (FILE_ATTRIBUTE_NORMAL)
;   [rsp+30h] = CreateFileW arg7  (NULL)
;   [rsp+38h] = saved path pointer
;   [rsp+40h] = local handle
;   [rsp+48h] = local file size
;   [rsp+50h] = local slot index
;   [rsp+58h] = local slot record base
; ============================================================================

FabricShardTableOpen PROC FRAME
    sub rsp, 68h
    .allocstack 68h
    .endprolog
    mov qword ptr [g_fabric_open_stage_f1d4], 1

    ; Verify table is initialized.
    cmp qword ptr g_ShardTableReady, 0
    je  fsto_fail

    test rcx, rcx
    jz fsto_fail
    mov qword ptr [rsp+38h], rcx
    xor r10d, r10d
fsto_find:
    cmp r10d, FABRIC_MAX_SHARDS
    jae fsto_fail
    mov eax, r10d
    imul rax, SHARD_RECORD_SIZE
    lea r11, g_ShardTable
    add rax, r11
    cmp qword ptr [rax+SHARD_STATE_OFFSET], SLOT_OPEN
    je fsto_next
    mov qword ptr [rsp+50h], r10
    mov qword ptr [rsp+58h], rax
    mov qword ptr [g_fabric_open_stage_f1d4], 2
    jmp fsto_open
fsto_next:
    inc r10d
    jmp fsto_find
fsto_open:
    mov rcx, qword ptr [rsp+38h]
    mov edx, GENERIC_READ
    mov r8d, FILE_SHARE_READ
    xor r9d, r9d
    mov qword ptr [rsp+20h], OPEN_EXISTING
    mov qword ptr [rsp+28h], FILE_ATTRIBUTE_NORMAL
    mov qword ptr [rsp+30h], 0
    call CreateFileW
    cmp rax, INVALID_HANDLE_VALUE
    je fsto_fail
    mov qword ptr [rsp+40h], rax
    mov qword ptr [g_fabric_open_stage_f1d4], 3
    mov rcx, rax
    ; Capture the 64-bit LARGE_INTEGER directly in the reserved slot.  The
    ; slot address is stack-preserved because GetFileSizeEx clobbers volatile
    ; registers under the Windows x64 ABI.
    mov rax, qword ptr [rsp+58h]
    lea rdx, [rax+SHARD_SIZE_OFFSET]
    call GetFileSizeEx
    test eax, eax
    jz fsto_close_fail
    mov qword ptr [g_fabric_open_stage_f1d4], 4
    mov rax, qword ptr [rsp+58h]
    mov rcx, qword ptr [rsp+40h]
    mov qword ptr [rax+SHARD_HND_OFFSET], rcx
    mov qword ptr [g_fabric_open_stage_f1d4], 5
    inc qword ptr [rax+SHARD_GEN_OFFSET]
    mov qword ptr [g_fabric_open_stage_f1d4], 6
    mov qword ptr [rax+SHARD_STATE_OFFSET], SLOT_OPEN
    mov qword ptr [g_fabric_open_stage_f1d4], 7
    mov rax, qword ptr [rsp+50h]
    mov qword ptr [g_fabric_open_stage_f1d4], 8
    add rsp, 68h
    ret
fsto_close_fail:
    mov rcx, qword ptr [rsp+40h]
    call CloseHandle

fsto_fail:
    mov rax, -1
    add rsp, 68h
    ret

FabricShardTableOpen ENDP

; ============================================================================
; FabricShardTableReadAt
;
; RCX = slot index
; RDX = file-relative offset within shard
; R8  = destination buffer
; R9  = requested byte count (must fit DWORD)
;   [caller's rsp+20h] = pointer to output bytes-read (QWORD)  -- 5th arg
;
; Returns:
;   EAX = 1 only when the entire requested range is read
;   EAX = 0 on failure, short read, invalid slot, or out-of-range offset
;
; Uses OVERLAPPED I/O with the offset embedded; no SetFilePointerEx needed.
; Per-slot SRW lock serializes access to that shard only.
;
; Stack layout (sub rsp, 80h):
;   [rsp+00h] = slot index (saved RCX)
;   [rsp+08h] = offset (saved RDX)
;   [rsp+10h] = destination (saved R8)
;   [rsp+18h] = length (saved R9)
;   [rsp+20h] = lpOverlapped pointer (&OVERLAPPED at [rsp+38h])  -- ReadFile arg5
;   [rsp+28h] = bytes-read output pointer (5th arg from caller)
;   [rsp+30h] = OVERLAPPED.Internal (8 bytes)
;   [rsp+38h] = OVERLAPPED.InternalHigh (8 bytes)
;   [rsp+40h] = OVERLAPPED.Offset low (4 bytes)
;   [rsp+44h] = OVERLAPPED.OffsetHigh (4 bytes)
;   [rsp+48h] = OVERLAPPED.hEvent (8 bytes)
;   [rsp+50h] = local handle copy
;   [rsp+58h] = local bytes read (DWORD)
; ============================================================================

FabricShardTableReadAt PROC FRAME
    sub rsp, 80h
    .allocstack 80h
    .endprolog

    ; Save register args.
    mov qword ptr [rsp+00h], rcx    ; slot index
    mov qword ptr [rsp+08h], rdx    ; offset
    mov qword ptr [rsp+10h], r8     ; destination
    mov qword ptr [rsp+18h], r9     ; length

    ; The caller's 5th argument (bytes-read output pointer) is at the
    ; caller's [rsp+20h]. After CALL pushes the return address (8 bytes)
    ; and our prologue (3 pushes + sub rsp, 80h = 104h), that address is
    ; [rsp+20h+8+80h] = [rsp+0A8h].
    mov rax, qword ptr [rsp+0A8h]
    mov qword ptr [rsp+28h], rax    ; bytes-read output pointer

    ; Validate arguments.
    mov rax, qword ptr [rsp+10h]    ; destination
    test rax, rax
    jz  fstra_fail

    mov rax, qword ptr [rsp+28h]    ; bytes-read output
    test rax, rax
    jz  fstra_fail

    mov rax, qword ptr [rsp+18h]    ; length
    test rax, rax
    jz  fstra_zero_length

    ; Reject lengths whose high 32 bits are non-zero (DWORD limit).
    mov rax, qword ptr [rsp+18h]
    shr rax, 32
    test eax, eax
    jnz fstra_fail

    ; Validate slot index.
    mov rax, qword ptr [rsp+00h]    ; slot index
    cmp rax, FABRIC_MAX_SHARDS
    jae fstra_fail

    ; Compute slot record base address into RAX (volatile).
    mov rax, qword ptr [rsp+00h]
    imul rax, SHARD_RECORD_SIZE
    lea r10, g_ShardTable           ; r10 = table base (volatile)
    add rax, r10
    mov qword ptr [rsp+00h], rax    ; temporarily store slot base here
    mov rax, qword ptr [rsp+00h]    ; slot base

    ; Acquire this slot's SRW lock.
    lea rcx, [rax+SHARD_LOCK_OFFSET]
    call AcquireSRWLockExclusive

    ; AcquireSRWLockExclusive is an external call; RAX is volatile. Rebuild
    ; the slot address before reading the published fields.
    mov rax, qword ptr [rsp+00h]
    imul rax, SHARD_RECORD_SIZE
    lea r10, g_ShardTable
    add rax, r10

    ; Get handle and size from slot record.
    mov rcx, qword ptr [rax+SHARD_HND_OFFSET]
    cmp rcx, INVALID_HANDLE_VALUE
    je  fstra_unlock_fail

    mov qword ptr [rsp+50h], rcx    ; save handle locally

    mov rcx, qword ptr [rsp+00h]    ; offset
    cmp rcx, qword ptr [rax+SHARD_SIZE_OFFSET]
    ja  fstra_unlock_fail

    mov rdx, qword ptr [rax+SHARD_SIZE_OFFSET]
    sub rdx, rcx                    ; remaining bytes in file

    cmp qword ptr [rsp+18h], rdx    ; length <= remaining?
    ja  fstra_unlock_fail

    ; Set OVERLAPPED offset fields from 64-bit logical offset.
    mov rcx, qword ptr [rsp+00h]
    mov eax, ecx                    ; low 32 bits
    mov dword ptr [rsp+48h], eax    ; OVERLAPPED.Offset
    shr rcx, 32
    mov eax, ecx                    ; high 32 bits
    mov dword ptr [rsp+4Ch], eax    ; OVERLAPPED.OffsetHigh

    ; Zero rest of OVERLAPPED.
    mov qword ptr [rsp+38h], 0      ; Internal = 0
    mov qword ptr [rsp+40h], 0      ; InternalHigh = 0
    mov qword ptr [rsp+50h], 0      ; hEvent = NULL (synchronous)

    ; ReadFile(handle, buffer, length, &bytesRead, &overlapped)
    ;   RCX = handle
    ;   RDX = buffer
    ;   R8  = length (DWORD)
    ;   R9  = &bytesRead (local DWORD at [rsp+58h])
    ;   [rsp+20h] = &OVERLAPPED (at [rsp+38h]) with 64-bit offset embedded
    mov rcx, qword ptr [rsp+50h]    ; handle
    mov rdx, qword ptr [rsp+10h]    ; destination buffer
    mov r8d, dword ptr [rsp+18h]    ; length (DWORD)
    lea r9, [rsp+58h]               ; bytes read output (local DWORD)
    lea r10, [rsp+38h]              ; &OVERLAPPED with offset embedded
    mov qword ptr [rsp+20h], r10    ; 5th arg: lpOverlapped = &OVERLAPPED

    call ReadFile

    test eax, eax
    jz  fstra_unlock_fail

    test eax, eax
    jz  fstra_unlock_fail

    ; Require an exact read.
    xor rax, rax                    ; zero-extend bytes read into RAX
    mov eax, dword ptr [rsp+58h]    ; bytes read (32-bit value)
    cmp rax, qword ptr [rsp+18h]
    jne fstra_unlock_fail

    ; Publish bytes read to caller's output pointer.
    ; Read the 5th argument directly from its stack position [rsp+0A8h]
    ; (per the prologue comment: [rsp+20h+8+80h] = [rsp+0A8h]).
    mov rcx, qword ptr [rsp+0A8h]   ; caller's output pointer
    mov qword ptr [g_fabric_last_ctx], rcx   ; diagnostic: save output pointer address
    mov rax, qword ptr [rsp+58h]    ; bytes read (zero-extended from DWORD)
    mov qword ptr [g_fabric_last_rax], rax  ; diagnostic: save bytes_read value
    mov qword ptr [rcx], rax        ; write bytes read to caller's output
    mov qword ptr [g_fabric_last_bytes_read], rax  ; diagnostic: also save to global

    ; Release slot lock. RAX currently holds bytes-read; recompute slot base.
    mov rax, qword ptr [rsp+00h]    ; slot index
    imul rax, SHARD_RECORD_SIZE
    lea r10, g_ShardTable
    add rax, r10
    lea rcx, [rax+SHARD_LOCK_OFFSET]
    call ReleaseSRWLockExclusive

    mov eax, 1
    add rsp, 80h
    ret

fstra_unlock_fail:
    ; Release slot lock on failure path. Recompute slot base.
    mov rax, qword ptr [rsp+00h]    ; slot index
    imul rax, SHARD_RECORD_SIZE
    lea r10, g_ShardTable
    add rax, r10
    lea rcx, [rax+SHARD_LOCK_OFFSET]
    call ReleaseSRWLockExclusive
    jmp fstra_fail

fstra_fail:
    ; Zero caller's output pointer if valid.
    ; Read the 5th argument directly from its stack position [rsp+0A8h].
    mov rcx, qword ptr [rsp+0A8h]
    test rcx, rcx
    jz  fstra_fail_return
    mov qword ptr [rcx], 0

fstra_fail_return:
    xor eax, eax
    add rsp, 80h
    ret

fstra_zero_length:
    mov rcx, qword ptr [rsp+28h]
    test rcx, rcx
    jz  fstra_zero_return
    mov qword ptr [rcx], 0

fstra_zero_return:
    mov eax, 1
    add rsp, 80h
    ret

FabricShardTableReadAt ENDP

; ============================================================================
; FabricShardTableClose
;
; RCX = slot index
;
; Returns:
;   EAX = 1 success (or slot already free)
;   EAX = 0 invalid slot index
; ============================================================================

FabricShardTableClose PROC FRAME
    sub rsp, 48h
    .allocstack 48h
    .endprolog

    cmp rcx, FABRIC_MAX_SHARDS
    jae fstc_fail
    mov qword ptr [rsp+40h], rcx

    ; Compute slot base, acquire lock, check state
    lea rax, g_ShardTable
    mov r8, qword ptr [rsp+40h]
    imul r8, SHARD_RECORD_SIZE
    add rax, r8
    jc fstc_fail

    lea rcx, [rax+SHARD_LOCK_OFFSET]
    call AcquireSRWLockExclusive

    ; RAX may be corrupted by AcquireSRWLockExclusive; rebuild slot base
    lea rax, g_ShardTable
    mov r8, qword ptr [rsp+40h]
    imul r8, SHARD_RECORD_SIZE
    add rax, r8

    cmp qword ptr [rax+SHARD_STATE_OFFSET], SLOT_OPEN
    je  fstc_is_open

    lea rcx, [rax+SHARD_LOCK_OFFSET]
    call ReleaseSRWLockExclusive

    mov eax, 1
    add rsp, 48h
    ret

fstc_is_open:
    mov rcx, qword ptr [rax+SHARD_HND_OFFSET]
    cmp rcx, INVALID_HANDLE_VALUE
    je  fstc_mark_free

    call CloseHandle

    ; CloseHandle is external and clobbers RAX; rebuild the slot address
    ; before clearing the record.
    lea rax, g_ShardTable
    mov r8, qword ptr [rsp+40h]
    imul r8, SHARD_RECORD_SIZE
    add rax, r8

fstc_mark_free:
    mov qword ptr [rax+SHARD_HND_OFFSET], INVALID_HANDLE_VALUE
    mov qword ptr [rax+SHARD_SIZE_OFFSET], 0
    mov qword ptr [rax+SHARD_STATE_OFFSET], SLOT_FREE
    ; generation stays (monotonic, detects stale refs)

    lea rcx, [rax+SHARD_LOCK_OFFSET]
    call ReleaseSRWLockExclusive

    mov eax, 1
    add rsp, 48h
    ret

fstc_fail:
    xor eax, eax
    add rsp, 48h
    ret
FabricShardTableClose ENDP

; ============================================================================
; FabricShardTableGetSize
;
; RCX = slot index
; RDX = pointer to output QWORD size
;
; Returns:
;   EAX = 1 success
;   EAX = 0 invalid slot or null output
; ============================================================================

FabricShardTableGetSize PROC FRAME
    sub rsp, 48h
    .allocstack 48h
    .endprolog

    test rdx, rdx
    jz fstg_fail

    cmp rcx, FABRIC_MAX_SHARDS
    jae fstg_fail
    mov qword ptr [rsp+40h], rcx
    mov qword ptr [rsp+38h], rdx

    ; Compute slot base, acquire lock
    lea rax, g_ShardTable
    mov r8, qword ptr [rsp+40h]
    imul r8, SHARD_RECORD_SIZE
    add rax, r8
    jc fstg_fail

    lea rcx, [rax+SHARD_LOCK_OFFSET]
    call AcquireSRWLockExclusive

    ; RAX may be corrupted; recompute slot base
    lea rax, g_ShardTable
    mov r8, qword ptr [rsp+40h]
    imul r8, SHARD_RECORD_SIZE
    add rax, r8

    cmp qword ptr [rax+SHARD_STATE_OFFSET], SLOT_OPEN
    je  fstg_is_open

    lea rcx, [rax+SHARD_LOCK_OFFSET]
    call ReleaseSRWLockExclusive
    jmp fstg_fail

fstg_is_open:
    mov rax, qword ptr [rax+SHARD_SIZE_OFFSET]
    mov rcx, qword ptr [rsp+38h]
    mov qword ptr [rcx], rax

    mov rax, qword ptr [rsp+40h]
    imul rax, SHARD_RECORD_SIZE
    lea r10, g_ShardTable
    add rax, r10
    lea rcx, [rax+SHARD_LOCK_OFFSET]
    call ReleaseSRWLockExclusive

    mov eax, 1
    add rsp, 48h
    ret

fstg_fail:
    xor eax, eax
    add rsp, 48h
    ret
FabricShardTableGetSize ENDP

; ============================================================================
; FabricShardTableShutdown
;
; Closes all open shards and resets the table. Table remains allocated.
;
; EAX = 1 success
; ============================================================================

FabricShardTableShutdown PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    mov qword ptr g_ShardTableReady, 0

    xor rbx, rbx            ; rbx = slot index
    lea rsi, g_ShardTable

fsts_loop:
    cmp rbx, FABRIC_MAX_SHARDS
    jae fsts_done

    cmp qword ptr [rsi+SHARD_STATE_OFFSET], SLOT_OPEN
    je  fsts_close_this

    add rsi, SHARD_RECORD_SIZE
    inc rbx
    jmp fsts_loop

fsts_close_this:
    lea rcx, [rsi+SHARD_LOCK_OFFSET]
    call AcquireSRWLockExclusive

    mov rcx, qword ptr [rsi+SHARD_HND_OFFSET]
    cmp rcx, INVALID_HANDLE_VALUE
    je  fsts_unlock_slot

    call CloseHandle

fsts_unlock_slot:
    mov qword ptr [rsi+SHARD_HND_OFFSET], INVALID_HANDLE_VALUE
    mov qword ptr [rsi+SHARD_SIZE_OFFSET], 0
    mov qword ptr [rsi+SHARD_STATE_OFFSET], SLOT_FREE

    lea rcx, [rsi+SHARD_LOCK_OFFSET]
    call ReleaseSRWLockExclusive

    add rsi, SHARD_RECORD_SIZE
    inc rbx
    jmp fsts_loop

fsts_done:
    mov qword ptr g_ShardTableReady, 0
    mov qword ptr g_shard_table_base, 0
    mov qword ptr g_shard_table_count, 0

    mov eax, 1
    add rsp, 28h
    pop rsi
    pop rbx
    ret

FabricShardTableShutdown ENDP

; Diagnostic raw slot dump. RCX = slot index, RDX = 64-byte output buffer.
; EAX = 0 success, 1 invalid arguments.
FabricShardTableDumpSlot PROC
    cmp rcx, FABRIC_MAX_SHARDS
    jae fstds_bad
    test rdx, rdx
    jz fstds_bad
    imul rcx, SHARD_RECORD_SIZE
    lea rax, g_ShardTable
    add rax, rcx
    mov r8d, 8
fstds_copy:
    mov r9, qword ptr [rax]
    mov qword ptr [rdx], r9
    add rax, 8
    add rdx, 8
    dec r8d
    jnz fstds_copy
    xor eax, eax
    ret
fstds_bad:
    mov eax, 1
    ret
FabricShardTableDumpSlot ENDP

END
