; ============================================================================
; RawrXD Fabric Core — Source Drop 01 (corrected)
; Target: Windows x64 / MASM ml64
;
; Logical capacity: 3,200 GiB = 3,435,973,836,800 bytes
;
; No third-party dependencies.
; Uses Windows kernel32 APIs only.
;
; Public exports:
;   FabricGetCapacity
;   FabricValidateRange
;   FabricOpenShard
;   FabricReadAt
;   FabricCloseShard
;   FabricGetShardSize
;
; Calling convention: Microsoft x64 ABI.
; Return convention:
;   BOOL-style functions: EAX = 1 success, 0 failure.
;   FabricGetCapacity: RAX = logical capacity.
; ============================================================================

option casemap:none

includelib kernel32.lib

EXTERN CreateFileW:PROC
EXTERN GetFileSizeEx:PROC
EXTERN SetFilePointerEx:PROC
EXTERN ReadFile:PROC
EXTERN CloseHandle:PROC
EXTERN AcquireSRWLockExclusive:PROC
EXTERN ReleaseSRWLockExclusive:PROC

PUBLIC FabricGetCapacity
PUBLIC FabricValidateRange
PUBLIC FabricOpenShard
PUBLIC FabricReadAt
PUBLIC FabricCloseShard
PUBLIC FabricGetShardSize

; ---------------------------------------------------------------------------
; Constants
; ---------------------------------------------------------------------------

FABRIC_CAPACITY       EQU 0000032000000000h ; 3,435,973,836,800 bytes (3,200 GiB)
GENERIC_READ          EQU 80000000h
FILE_SHARE_READ       EQU 00000001h
OPEN_EXISTING         EQU 00000003h
FILE_ATTRIBUTE_NORMAL EQU 00000080h
INVALID_HANDLE_VALUE  EQU -1
FILE_BEGIN            EQU 0

; ---------------------------------------------------------------------------
; Global state
; ---------------------------------------------------------------------------

.data

ALIGN 8

g_FabricCapacity QWORD FABRIC_CAPACITY
g_ShardHandle    QWORD INVALID_HANDLE_VALUE
g_ShardSize      QWORD 0

; SRW lock is statically initialized to zero.
ALIGN 8
g_ShardLock      QWORD 0

.code

; ============================================================================
; FabricGetCapacity
;
; Returns:
;   RAX = 3,435,973,836,800
;
; This is a logical capacity declaration. It does not reserve RAM or VRAM.
; ============================================================================

FabricGetCapacity PROC
    mov rax, g_FabricCapacity
    ret
FabricGetCapacity ENDP

; ============================================================================
; FabricValidateRange
;
; RCX = logical offset
; RDX = requested length
;
; Returns:
;   EAX = 1 if [offset, offset+length) is within logical capacity
;   EAX = 0 otherwise
;
; Overflow-safe: checks length against capacity-offset.
; Zero-length ranges are accepted when offset <= capacity.
; ============================================================================

FabricValidateRange PROC

    mov rax, g_FabricCapacity

    cmp rcx, rax
    ja  fvr_invalid

    sub rax, rcx
    cmp rdx, rax
    ja  fvr_invalid

    mov eax, 1
    ret

fvr_invalid:
    xor eax, eax
    ret

FabricValidateRange ENDP

; ============================================================================
; FabricOpenShard
;
; RCX = pointer to null-terminated UTF-16 path
; RDX = pointer to output HANDLE (QWORD)
; R8  = pointer to output file size (QWORD)
;
; Returns:
;   EAX = 1 success, 0 failure
;
; Opens an existing shard read-only.
; Replaces any previously open shard.
; ============================================================================

FabricOpenShard PROC FRAME
    sub rsp, 68h
    .allocstack 68h
    .endprolog

    mov qword ptr [rsp+40h], rcx
    mov qword ptr [rsp+48h], rdx
    mov qword ptr [rsp+50h], r8

    ; CreateFileW(path, GENERIC_READ, FILE_SHARE_READ,
    ;             NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL)

    mov rcx, qword ptr [rsp+40h]
    mov edx, GENERIC_READ
    mov r8d, FILE_SHARE_READ
    xor r9d, r9d

    mov qword ptr [rsp+20h], OPEN_EXISTING
    mov qword ptr [rsp+28h], FILE_ATTRIBUTE_NORMAL
    mov qword ptr [rsp+30h], 0

    call CreateFileW

    cmp rax, INVALID_HANDLE_VALUE
    je  fos_fail

    mov qword ptr [rsp+58h], rax

    ; Obtain file size.

    mov rcx, rax
    lea rdx, [rsp+60h]
    call GetFileSizeEx

    test eax, eax
    jz fos_close_fail

    ; Publish new handle and size under exclusive lock.

    lea rcx, g_ShardLock
    call AcquireSRWLockExclusive

    mov rax, g_ShardHandle
    cmp rax, INVALID_HANDLE_VALUE
    je  fos_publish

    mov rcx, rax
    call CloseHandle

fos_publish:
    mov rax, qword ptr [rsp+58h]
    mov g_ShardHandle, rax

    mov rax, qword ptr [rsp+60h]
    mov g_ShardSize, rax

    lea rcx, g_ShardLock
    call ReleaseSRWLockExclusive

    ; Fill caller outputs.

    mov rax, qword ptr [rsp+48h]
    test rax, rax
    jz fos_no_handle_output

    mov rcx, qword ptr [rsp+58h]
    mov qword ptr [rax], rcx

fos_no_handle_output:
    mov rax, qword ptr [rsp+50h]
    test rax, rax
    jz fos_success

    mov rcx, qword ptr [rsp+60h]
    mov qword ptr [rax], rcx

fos_success:
    mov eax, 1
    add rsp, 68h
    ret

fos_close_fail:
    mov rcx, qword ptr [rsp+58h]
    call CloseHandle

fos_fail:
    xor eax, eax
    add rsp, 68h
    ret

FabricOpenShard ENDP

; ============================================================================
; FabricReadAt
;
; RCX = file-relative offset
; RDX = destination buffer
; R8  = requested byte count (must fit DWORD)
; R9  = pointer to output bytes-read (QWORD)
;
; Returns:
;   EAX = 1 only when the entire requested range is read
;   EAX = 0 on failure or short read
;
; The seek/read pair is protected by an SRW lock.
; Reads are limited to DWORD length per call.
; ============================================================================

FabricReadAt PROC FRAME
    ; Locals:
    ; +20h = offset
    ; +28h = destination
    ; +30h = length
    ; +38h = bytes-read output pointer
    ; +40h = local DWORD bytes read
    ; +48h = OVERLAPPED.Internal (8 bytes)
    ; +50h = OVERLAPPED.InternalHigh (8 bytes)
    ; +58h = OVERLAPPED.Offset (4 bytes)  low 32 bits of file offset
    ; +5Ch = OVERLAPPED.OffsetHigh (4 bytes) high 32 bits of file offset
    ; +60h = OVERLAPPED.hEvent (8 bytes)  NULL = synchronous
    ; +68h = local handle copy
    sub rsp, 80h
    .allocstack 80h
    .endprolog

    mov qword ptr [rsp+20h], rcx
    mov qword ptr [rsp+28h], rdx
    mov qword ptr [rsp+30h], r8
    mov qword ptr [rsp+38h], r9

    mov dword ptr [rsp+40h], 0

    ; Initialize OVERLAPPED structure (synchronous, hEvent = NULL)
    mov qword ptr [rsp+48h], 0      ; Internal = 0
    mov qword ptr [rsp+50h], 0      ; InternalHigh = 0
    mov qword ptr [rsp+60h], 0      ; hEvent = NULL

    ; Validate arguments.

    test rdx, rdx
    jz fra_fail

    test r8, r8
    jz fra_zero_length

    ; Corrected DWORD check: reject lengths whose high 32 bits are non-zero.
    mov rax, r8
    shr rax, 32
    test eax, eax
    jnz fra_fail

    ; Read must fit inside the currently open shard.

    lea rcx, g_ShardLock
    call AcquireSRWLockExclusive

    mov rax, g_ShardHandle
    cmp rax, INVALID_HANDLE_VALUE
    je  fra_unlock_fail

    mov qword ptr [rsp+68h], rax    ; save handle locally

    mov rax, qword ptr [rsp+20h]
    cmp rax, g_ShardSize
    ja  fra_unlock_fail

    mov rdx, g_ShardSize
    sub rdx, rax

    cmp qword ptr [rsp+30h], rdx
    ja  fra_unlock_fail

    ; Set OVERLAPPED offset fields from 64-bit logical offset.
    mov eax, dword ptr [rsp+20h]    ; low 32 bits
    mov dword ptr [rsp+58h], eax    ; OVERLAPPED.Offset
    mov eax, dword ptr [rsp+24h]    ; high 32 bits
    mov dword ptr [rsp+5Ch], eax    ; OVERLAPPED.OffsetHigh

    ; ReadFile(handle, buffer, length, &bytesRead, &overlapped)
    ; OVERLAPPED supplies the file offset; no SetFilePointerEx needed.
    mov rcx, qword ptr [rsp+68h]    ; handle
    mov rdx, qword ptr [rsp+28h]    ; buffer
    mov r8d, dword ptr [rsp+30h]    ; length (DWORD)
    lea r9, [rsp+40h]               ; &bytesRead (local DWORD)
    mov qword ptr [rsp+20h], 0      ; not used (5th arg passed in R10? No - ReadFile 5th arg is stack)

    ; ReadFile 5th parameter (lpOverlapped) goes on stack at [rsp+20h]
    ; But we already use [rsp+20h] for offset. Use R10? No, x64 ABI doesn't have R10 for args.
    ; The 5th argument must go on the stack after shadow space.
    ; Shadow space is [rsp+00]-[rsp+1F]. 5th arg goes at [rsp+20h].
    ; But [rsp+20h] holds the offset local. We need to save/restore it.
    ; Actually, we already copied offset to OVERLAPPED at [rsp+58h]/[rsp+5Ch],
    ; so [rsp+20h] is free to use as the 5th argument slot.

    lea r10, [rsp+48h]              ; r10 = &OVERLAPPED (not used as arg register)
    mov qword ptr [rsp+20h], r10    ; 5th arg: lpOverlapped = &OVERLAPPED

    call ReadFile

    test eax, eax
    jz fra_unlock_fail

    ; Require an exact read.

    mov eax, dword ptr [rsp+40h]
    cmp rax, qword ptr [rsp+30h]
    jne fra_unlock_fail

    ; Publish bytes read.

    mov rcx, qword ptr [rsp+38h]
    test rcx, rcx
    jz fra_unlock_success

    mov qword ptr [rcx], rax

fra_unlock_success:
    lea rcx, g_ShardLock
    call ReleaseSRWLockExclusive

    mov eax, 1
    add rsp, 80h
    ret

fra_unlock_fail:
    lea rcx, g_ShardLock
    call ReleaseSRWLockExclusive

fra_fail:
    mov rcx, qword ptr [rsp+38h]
    test rcx, rcx
    jz fra_fail_return

    mov qword ptr [rcx], 0

fra_fail_return:
    xor eax, eax
    add rsp, 80h
    ret

fra_zero_length:
    mov rcx, qword ptr [rsp+38h]
    test rcx, rcx
    jz fra_zero_return

    mov qword ptr [rcx], 0

fra_zero_return:
    mov eax, 1
    add rsp, 80h
    ret

FabricReadAt ENDP

; ============================================================================
; FabricGetShardSize
;
; RCX = pointer to output QWORD
;
; Returns:
;   EAX = 1 success, 0 if no shard is open or output is null
; ============================================================================

FabricGetShardSize PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    test rcx, rcx
    jz fgss_fail

    mov qword ptr [rsp+20h], rcx

    lea rcx, g_ShardLock
    call AcquireSRWLockExclusive

    mov rax, g_ShardHandle
    cmp rax, INVALID_HANDLE_VALUE
    je  fgss_unlock_fail

    mov rax, g_ShardSize
    mov rcx, qword ptr [rsp+20h]
    mov qword ptr [rcx], rax

    lea rcx, g_ShardLock
    call ReleaseSRWLockExclusive

    mov eax, 1
    add rsp, 28h
    ret

fgss_unlock_fail:
    lea rcx, g_ShardLock
    call ReleaseSRWLockExclusive

    add rsp, 28h

fgss_fail:
    xor eax, eax
    ret

FabricGetShardSize ENDP

; ============================================================================
; FabricCloseShard
;
; Closes the current shard.
; Returns EAX = 1 if closed or already closed.
; ============================================================================

FabricCloseShard PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    lea rcx, g_ShardLock
    call AcquireSRWLockExclusive

    mov rax, g_ShardHandle
    cmp rax, INVALID_HANDLE_VALUE
    je  fcs_already_closed

    mov g_ShardHandle, INVALID_HANDLE_VALUE
    mov g_ShardSize, 0

    mov rcx, rax
    call CloseHandle

    ; Corrected: preserve CloseHandle result before ReleaseSRWLockExclusive
    ; can overwrite EAX.
    mov dword ptr [rsp+20h], eax

    lea rcx, g_ShardLock
    call ReleaseSRWLockExclusive

    mov eax, dword ptr [rsp+20h]

    add rsp, 28h
    ret

fcs_already_closed:
    mov g_ShardSize, 0

    lea rcx, g_ShardLock
    call ReleaseSRWLockExclusive

    mov eax, 1
    add rsp, 28h
    ret

FabricCloseShard ENDP

END
