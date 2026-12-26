; ============================================================================
; fabric_address_space.asm — 3,200 GiB Sparse Logical-to-Physical Map (x64 MASM)
; ============================================================================
; Implements NU-3200 Row 6 (3,200 GiB sparse mapping):
;   - Logical namespace [0, 0000032000000000h) = 3,435,973,836,800 bytes (3,200 GiB)
;   - Honest sparse mapping: mapped extents resolve to real (shard_slot, shard_offset)
;   - Rejects overlapping extents (FABRIC_STATUS_ERR_OVERLAP)
;   - Unmapped ranges fail closed with FABRIC_STATUS_ERR_UNMAPPED (zero fake capacity!)
;   - Thread-safe under g_SpaceLock (SRWLOCK); zero CRT dependencies
; ============================================================================

OPTION CASEMAP:NONE

INCLUDE fabric_constants.inc
INCLUDE fabric_layout.inc

EXTERN VirtualAlloc:PROC
EXTERN VirtualFree:PROC
EXTERN AcquireSRWLockExclusive:PROC
EXTERN ReleaseSRWLockExclusive:PROC
EXTERN FabricShardTableGetSize:PROC

includelib kernel32.lib

PUBLIC FabricSpaceInit
PUBLIC FabricMapExtent
PUBLIC FabricResolveLogical
PUBLIC FabricUnmapExtent
PUBLIC FabricSpaceQueryStats
PUBLIC FabricSpaceShutdown

.data
ALIGN 8
g_SpaceTableBase        QWORD 0
g_SpaceExtentCount      QWORD 0
g_SpaceMappedBytes      QWORD 0
g_SpaceLock             QWORD 0

.code

; int FabricSpaceInit(void) -> 0 (FABRIC_STATUS_OK) or error
FabricSpaceInit PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    cmp qword ptr [g_SpaceTableBase], 0
    jne fsi_invalid

    xor ecx, ecx
    mov rdx, FABRIC_MAX_SPACE_EXTENTS * SPACE_EXTENT_SIZE
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  fsi_oom

    mov qword ptr [g_SpaceTableBase], rax
    mov qword ptr [g_SpaceExtentCount], 0
    mov qword ptr [g_SpaceMappedBytes], 0
    xor eax, eax
    add rsp, 28h
    ret

fsi_oom:
    mov eax, FABRIC_STATUS_ERR_OOM
    add rsp, 28h
    ret
fsi_invalid:
    mov eax, FABRIC_STATUS_ERR_INVALID
    add rsp, 28h
    ret
FabricSpaceInit ENDP

; int FabricMapExtent(uint64_t logical_start, uint64_t length, uint32_t shard_slot, uint64_t shard_offset)
; Returns FABRIC_STATUS_OK (0), or INVALID / OVERLAP / OOM.
; INVALID also if shard_slot is not an open shard, shard_offset+length overflows, or the extent ends past the shard file size.
; Entry RSP: 8 mod 16. 6 pushes (48B) + 30h (48B) = 96B -> RSP 0 mod 16.
FabricMapExtent PROC FRAME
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
    sub rsp, 30h
    .allocstack 30h
    .endprolog

    cmp qword ptr [g_SpaceTableBase], 0
    je  fme_invalid
    test rdx, rdx
    jz  fme_invalid

    ; Validate [logical_start, logical_start + length) <= FABRIC_CAPACITY_BYTES (3,200 GiB)
    mov r12, rcx                    ; logical_start
    mov r13, rdx                    ; length
    mov rax, r12
    add rax, r13
    jc  fme_invalid
    mov r10, FABRIC_CAPACITY_BYTES
    cmp rax, r10
    ja  fme_invalid
    mov rdi, rax                    ; rdi = new_end

    mov ebx, r8d                    ; shard_slot
    mov rsi, r9                     ; shard_offset
    ; K8: shard_slot must be an open shard, and [shard_offset, shard_offset+length) must lie inside that shard file.
    mov rax, rsi
    add rax, r13
    jc  fme_invalid
    mov r14, rax                    ; shard_offset + length
    mov ecx, ebx
    lea rdx, [rsp+20h]
    mov qword ptr [rsp+20h], 0
    call FabricShardTableGetSize
    test eax, eax
    jz  fme_invalid                 ; invalid slot, closed shard, or table not ready
    cmp r14, qword ptr [rsp+20h]
    ja  fme_invalid                 ; extent ends past EOF (ending exactly at EOF is allowed)

    lea rcx, [g_SpaceLock]
    call AcquireSRWLockExclusive

    mov r8, qword ptr [g_SpaceTableBase]
    xor ecx, ecx
    mov r11, -1                     ; free slot index (-1 = none)
fme_scan:
    cmp ecx, FABRIC_MAX_SPACE_EXTENTS
    jae fme_scan_done
    mov rax, rcx
    shl rax, SPACE_EXTENT_SHIFT
    add rax, r8
    cmp dword ptr [rax + SPACE_OFF_STATE], 0
    je  fme_is_free
    ; Check overlap: !(new_end <= existing_start || new_start >= existing_end)
    mov r9, qword ptr [rax + SPACE_OFF_LOGICAL_START]
    cmp rdi, r9
    jbe fme_next
    add r9, qword ptr [rax + SPACE_OFF_LENGTH]
    cmp r12, r9
    jae fme_next
    ; Overlap detected!
    lea rcx, [g_SpaceLock]
    call ReleaseSRWLockExclusive
    mov eax, FABRIC_STATUS_ERR_OVERLAP
    jmp fme_done

fme_is_free:
    cmp r11, -1
    jne fme_next
    mov r11, rcx
fme_next:
    inc ecx
    jmp fme_scan

fme_scan_done:
    cmp r11, -1
    je  fme_unlock_oom

    shl r11, SPACE_EXTENT_SHIFT
    add r11, r8
    mov qword ptr [r11 + SPACE_OFF_LOGICAL_START], r12
    mov qword ptr [r11 + SPACE_OFF_LENGTH], r13
    mov qword ptr [r11 + SPACE_OFF_SHARD_OFFSET], rsi
    mov dword ptr [r11 + SPACE_OFF_SHARD_SLOT], ebx
    mov dword ptr [r11 + SPACE_OFF_STATE], 1
    inc qword ptr [g_SpaceExtentCount]
    add qword ptr [g_SpaceMappedBytes], r13

    lea rcx, [g_SpaceLock]
    call ReleaseSRWLockExclusive
    xor eax, eax
    jmp fme_done

fme_unlock_oom:
    lea rcx, [g_SpaceLock]
    call ReleaseSRWLockExclusive
    mov eax, FABRIC_STATUS_ERR_OOM
    jmp fme_done

fme_invalid:
    mov eax, FABRIC_STATUS_ERR_INVALID
fme_done:
    add rsp, 30h
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
FabricMapExtent ENDP

; int FabricResolveLogical(uint64_t logical_offset, uint64_t length, uint32_t* shard_slot_out, uint64_t* shard_offset_out)
; Returns FABRIC_STATUS_OK (0) if fully covered by a mapped extent,
; FABRIC_STATUS_ERR_UNMAPPED (4) if unmapped, or FABRIC_STATUS_ERR_INVALID (1) if out of 3,200 GiB bounds.
FabricResolveLogical PROC FRAME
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

    cmp qword ptr [g_SpaceTableBase], 0
    je  frl_invalid
    test rdx, rdx
    jz  frl_invalid
    test r8, r8
    jz  frl_invalid
    test r9, r9
    jz  frl_invalid

    mov rbx, rcx                    ; logical_offset
    mov rsi, rdx                    ; length
    mov rdi, r8                     ; shard_slot_out
    mov r12, r9                     ; shard_offset_out

    mov rax, rbx
    add rax, rsi
    jc  frl_invalid
    mov r10, FABRIC_CAPACITY_BYTES
    cmp rax, r10
    ja  frl_invalid
    mov r11, rax                    ; req_end

    lea rcx, [g_SpaceLock]
    call AcquireSRWLockExclusive

    mov r8, qword ptr [g_SpaceTableBase]
    xor ecx, ecx
frl_scan:
    cmp ecx, FABRIC_MAX_SPACE_EXTENTS
    jae frl_unmapped
    mov rax, rcx
    shl rax, SPACE_EXTENT_SHIFT
    add rax, r8
    cmp dword ptr [rax + SPACE_OFF_STATE], 0
    je  frl_next
    mov r9, qword ptr [rax + SPACE_OFF_LOGICAL_START]
    cmp rbx, r9
    jb  frl_next
    mov rdx, r9
    add rdx, qword ptr [rax + SPACE_OFF_LENGTH]
    cmp r11, rdx
    ja  frl_next

    ; Found covering extent! Compute delta = logical_offset - extent.logical_start
    mov rdx, rbx
    sub rdx, r9
    add rdx, qword ptr [rax + SPACE_OFF_SHARD_OFFSET]
    mov ecx, dword ptr [rax + SPACE_OFF_SHARD_SLOT]
    mov dword ptr [rdi], ecx
    mov qword ptr [r12], rdx

    lea rcx, [g_SpaceLock]
    call ReleaseSRWLockExclusive
    xor eax, eax                    ; FABRIC_STATUS_OK
    jmp frl_done

frl_next:
    inc ecx
    jmp frl_scan

frl_unmapped:
    lea rcx, [g_SpaceLock]
    call ReleaseSRWLockExclusive
    mov eax, FABRIC_STATUS_ERR_UNMAPPED
    jmp frl_done

frl_invalid:
    mov eax, FABRIC_STATUS_ERR_INVALID
frl_done:
    add rsp, 28h
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
FabricResolveLogical ENDP

; int FabricUnmapExtent(uint64_t logical_start) -> 0 OK, UNMAPPED if not found
FabricUnmapExtent PROC FRAME
    push rbx
    .pushreg rbx
    sub rsp, 20h
    .allocstack 20h
    .endprolog

    cmp qword ptr [g_SpaceTableBase], 0
    je  fue_invalid
    mov rbx, rcx

    lea rcx, [g_SpaceLock]
    call AcquireSRWLockExclusive

    mov r8, qword ptr [g_SpaceTableBase]
    xor ecx, ecx
fue_scan:
    cmp ecx, FABRIC_MAX_SPACE_EXTENTS
    jae fue_not_found
    mov rax, rcx
    shl rax, SPACE_EXTENT_SHIFT
    add rax, r8
    cmp dword ptr [rax + SPACE_OFF_STATE], 0
    je  fue_next
    cmp qword ptr [rax + SPACE_OFF_LOGICAL_START], rbx
    jne fue_next

    mov rdx, qword ptr [rax + SPACE_OFF_LENGTH]
    sub qword ptr [g_SpaceMappedBytes], rdx
    dec qword ptr [g_SpaceExtentCount]
    mov dword ptr [rax + SPACE_OFF_STATE], 0
    lea rcx, [g_SpaceLock]
    call ReleaseSRWLockExclusive
    xor eax, eax
    add rsp, 20h
    pop rbx
    ret

fue_next:
    inc ecx
    jmp fue_scan

fue_not_found:
    lea rcx, [g_SpaceLock]
    call ReleaseSRWLockExclusive
    mov eax, FABRIC_STATUS_ERR_UNMAPPED
    add rsp, 20h
    pop rbx
    ret

fue_invalid:
    mov eax, FABRIC_STATUS_ERR_INVALID
    add rsp, 20h
    pop rbx
    ret
FabricUnmapExtent ENDP

; void FabricSpaceQueryStats(uint64_t* logical_cap, uint64_t* mapped_bytes, uint64_t* extent_count)
FabricSpaceQueryStats PROC
    test rcx, rcx
    jz  fsq_m
    mov rax, FABRIC_CAPACITY_BYTES
    mov qword ptr [rcx], rax
fsq_m:
    test rdx, rdx
    jz  fsq_c
    mov rax, qword ptr [g_SpaceMappedBytes]
    mov qword ptr [rdx], rax
fsq_c:
    test r8, r8
    jz  fsq_done
    mov rax, qword ptr [g_SpaceExtentCount]
    mov qword ptr [r8], rax
fsq_done:
    ret
FabricSpaceQueryStats ENDP

; int FabricSpaceShutdown(void) -> 1 ok
FabricSpaceShutdown PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov rcx, qword ptr [g_SpaceTableBase]
    test rcx, rcx
    jz  fss_done
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
    mov qword ptr [g_SpaceTableBase], 0
fss_done:
    mov qword ptr [g_SpaceExtentCount], 0
    mov qword ptr [g_SpaceMappedBytes], 0
    mov eax, 1
    add rsp, 28h
    ret
FabricSpaceShutdown ENDP

END
