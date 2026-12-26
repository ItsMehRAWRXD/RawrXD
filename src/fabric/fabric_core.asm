; ============================================================================
; fabric_core.asm — RawrXD NU-3200 Fabric Core (Native x64 MASM)
; ============================================================================
; Repaired in place:
;   - Uses fabric_constants.inc & fabric_layout.inc (FABRIC_CAPACITY_BYTES = 032000000000h)
;   - Fixes 16-byte stack misalignment in FabricReadAt (68h instead of 80h)
;   - Synchronous SetFilePointerEx + ReadFile under SRW lock (no invalid OVERLAPPED)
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

PUBLIC FabricGetCapacity
PUBLIC FabricValidateRange
PUBLIC FabricOpenShard
PUBLIC FabricReadAt
PUBLIC FabricGetShardSize
PUBLIC FabricCloseShard

.data
ALIGN 8
g_FabricCapacity    QWORD FABRIC_CAPACITY_BYTES
g_ShardHandle       QWORD INVALID_HANDLE_VALUE
g_ShardSize         QWORD 0
g_ShardLock         QWORD 0

.code

FabricGetCapacity PROC
    mov rax, qword ptr [g_FabricCapacity]
    ret
FabricGetCapacity ENDP

FabricValidateRange PROC
    mov r8, qword ptr [g_FabricCapacity]
    cmp rcx, r8
    ja  fvr_invalid
    mov rax, rcx
    add rax, rdx
    jc  fvr_invalid
    cmp rax, r8
    ja  fvr_invalid
    mov eax, 1
    ret
fvr_invalid:
    xor eax, eax
    ret
FabricValidateRange ENDP

FabricOpenShard PROC FRAME
    sub rsp, 68h
    .allocstack 68h
    .endprolog

    test rcx, rcx
    jz  fos_fail
    mov qword ptr [rsp+40h], rdx
    mov qword ptr [rsp+48h], r8

    mov edx, GENERIC_READ
    mov r8d, FILE_SHARE_READ
    xor r9d, r9d
    mov dword ptr [rsp+20h], OPEN_EXISTING
    mov dword ptr [rsp+28h], FILE_ATTRIBUTE_NORMAL
    mov qword ptr [rsp+30h], 0
    call CreateFileW
    cmp rax, INVALID_HANDLE_VALUE
    je  fos_fail
    mov qword ptr [rsp+50h], rax

    mov rcx, rax
    lea rdx, [rsp+58h]
    call GetFileSizeEx
    test eax, eax
    jz  fos_close_new

    lea rcx, [g_ShardLock]
    call AcquireSRWLockExclusive

    mov rcx, qword ptr [g_ShardHandle]
    cmp rcx, INVALID_HANDLE_VALUE
    je  fos_store
    call CloseHandle

fos_store:
    mov rax, qword ptr [rsp+50h]
    mov qword ptr [g_ShardHandle], rax
    mov rdx, qword ptr [rsp+58h]
    mov qword ptr [g_ShardSize], rdx

    lea rcx, [g_ShardLock]
    call ReleaseSRWLockExclusive

    mov r8, qword ptr [rsp+40h]
    test r8, r8
    jz  fos_no_hout
    mov rax, qword ptr [rsp+50h]
    mov qword ptr [r8], rax
fos_no_hout:
    mov r9, qword ptr [rsp+48h]
    test r9, r9
    jz  fos_ok
    mov rdx, qword ptr [rsp+58h]
    mov qword ptr [r9], rdx
fos_ok:
    mov eax, 1
    add rsp, 68h
    ret

fos_close_new:
    mov rcx, qword ptr [rsp+50h]
    call CloseHandle
fos_fail:
    xor eax, eax
    add rsp, 68h
    ret
FabricOpenShard ENDP

FabricReadAt PROC FRAME
    sub rsp, 68h
    .allocstack 68h
    .endprolog

    test r9, r9
    jz  fra_no_zero
    mov qword ptr [r9], 0
fra_no_zero:
    test rdx, rdx
    jz  fra_fail
    test r8d, r8d
    jz  fra_zero_len

    mov qword ptr [rsp+38h], rcx
    mov qword ptr [rsp+40h], rdx
    mov dword ptr [rsp+48h], r8d
    mov qword ptr [rsp+50h], r9
    mov dword ptr [rsp+58h], 0

    lea rcx, [g_ShardLock]
    call AcquireSRWLockExclusive

    mov rax, qword ptr [g_ShardHandle]
    cmp rax, INVALID_HANDLE_VALUE
    je  fra_unlock_fail

    mov rcx, qword ptr [rsp+38h]
    mov edx, dword ptr [rsp+48h]
    mov r8, rcx
    add r8, rdx
    jc  fra_unlock_fail
    cmp r8, qword ptr [g_ShardSize]
    ja  fra_unlock_fail

    mov rcx, rax
    mov rdx, qword ptr [rsp+38h]
    xor r8d, r8d
    mov r9d, FILE_BEGIN
    call SetFilePointerEx
    test eax, eax
    jz  fra_unlock_fail

    mov rcx, qword ptr [g_ShardHandle]
    mov rdx, qword ptr [rsp+40h]
    mov r8d, dword ptr [rsp+48h]
    lea r9, [rsp+58h]
    mov qword ptr [rsp+20h], 0
    call ReadFile
    test eax, eax
    jz  fra_unlock_fail

    mov eax, dword ptr [rsp+58h]
    mov rcx, qword ptr [rsp+50h]
    test rcx, rcx
    jz  fra_check_exact
    mov qword ptr [rcx], rax
fra_check_exact:
    cmp eax, dword ptr [rsp+48h]
    jne fra_unlock_fail

    lea rcx, [g_ShardLock]
    call ReleaseSRWLockExclusive
    mov eax, 1
    add rsp, 68h
    ret

fra_zero_len:
    mov eax, 1
    add rsp, 68h
    ret

fra_unlock_fail:
    lea rcx, [g_ShardLock]
    call ReleaseSRWLockExclusive
fra_fail:
    xor eax, eax
    add rsp, 68h
    ret
FabricReadAt ENDP

FabricGetShardSize PROC FRAME
    sub rsp, 38h
    .allocstack 38h
    .endprolog

    test rcx, rcx
    jz  fgss_fail
    mov qword ptr [rsp+28h], rcx

    lea rcx, [g_ShardLock]
    call AcquireSRWLockExclusive

    cmp qword ptr [g_ShardHandle], INVALID_HANDLE_VALUE
    je  fgss_unlock_fail
    mov rax, qword ptr [g_ShardSize]
    mov rcx, qword ptr [rsp+28h]
    mov qword ptr [rcx], rax

    lea rcx, [g_ShardLock]
    call ReleaseSRWLockExclusive
    mov eax, 1
    add rsp, 38h
    ret

fgss_unlock_fail:
    lea rcx, [g_ShardLock]
    call ReleaseSRWLockExclusive
fgss_fail:
    xor eax, eax
    add rsp, 38h
    ret
FabricGetShardSize ENDP

FabricCloseShard PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    lea rcx, [g_ShardLock]
    call AcquireSRWLockExclusive

    mov rcx, qword ptr [g_ShardHandle]
    cmp rcx, INVALID_HANDLE_VALUE
    je  fcs_done
    call CloseHandle
    mov qword ptr [g_ShardHandle], INVALID_HANDLE_VALUE
    mov qword ptr [g_ShardSize], 0

fcs_done:
    lea rcx, [g_ShardLock]
    call ReleaseSRWLockExclusive
    mov eax, 1
    add rsp, 28h
    ret
FabricCloseShard ENDP

END
