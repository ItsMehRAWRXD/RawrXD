; ============================================================================
; fabric_allocator.asm — Bounded Physical RAM Extent Allocator (x64 MASM)
; ============================================================================
; Implements Row 4 of NU-3200 gap map:
;   - Strict physical RAM ceiling (pool_bytes rounded to 4 KiB pages)
;   - Single VirtualAlloc arena + page-granularity bitmap for contiguous extents
;   - Thread-safe under g_AllocLock (SRWLOCK)
;   - Zero CRT dependencies (kernel32.lib only)
; ============================================================================

OPTION CASEMAP:NONE

INCLUDE fabric_constants.inc
INCLUDE fabric_layout.inc

EXTERN VirtualAlloc:PROC
EXTERN VirtualFree:PROC
EXTERN AcquireSRWLockExclusive:PROC
EXTERN ReleaseSRWLockExclusive:PROC

includelib kernel32.lib

PUBLIC FabricAllocInit
PUBLIC FabricAllocExtent
PUBLIC FabricFreeExtent
PUBLIC FabricAllocQueryStats
PUBLIC FabricAllocShutdown

.data
ALIGN 8
g_AllocArenaBase        QWORD 0
g_AllocBitmapBase       QWORD 0
g_AllocTotalPages       QWORD 0
g_AllocUsedPages        QWORD 0
g_AllocPeakPages        QWORD 0
g_AllocTotalAllocs      QWORD 0
g_AllocTotalFrees       QWORD 0
g_AllocLock             QWORD 0

.code

FabricAllocInit PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    cmp rcx, FABRIC_PAGE_BYTES
    jb  fai_invalid
    cmp qword ptr [g_AllocArenaBase], 0
    jne fai_invalid

    mov rbx, rcx
    shr rbx, FABRIC_PAGE_SHIFT
    test rbx, rbx
    jz  fai_invalid
    mov rsi, rbx
    shl rsi, FABRIC_PAGE_SHIFT

    xor ecx, ecx
    mov rdx, rsi
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  fai_oom
    mov qword ptr [g_AllocArenaBase], rax

    xor ecx, ecx
    mov rdx, rbx
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  fai_oom_free_arena
    mov qword ptr [g_AllocBitmapBase], rax

    mov qword ptr [g_AllocTotalPages], rbx
    mov qword ptr [g_AllocUsedPages], 0
    mov qword ptr [g_AllocPeakPages], 0
    mov qword ptr [g_AllocTotalAllocs], 0
    mov qword ptr [g_AllocTotalFrees], 0

    xor eax, eax
    add rsp, 28h
    pop rsi
    pop rbx
    ret

fai_oom_free_arena:
    mov rcx, qword ptr [g_AllocArenaBase]
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
    mov qword ptr [g_AllocArenaBase], 0
fai_oom:
    mov eax, FABRIC_STATUS_ERR_OOM
    add rsp, 28h
    pop rsi
    pop rbx
    ret
fai_invalid:
    mov eax, FABRIC_STATUS_ERR_INVALID
    add rsp, 28h
    pop rsi
    pop rbx
    ret
FabricAllocInit ENDP

FabricAllocExtent PROC FRAME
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

    test rdx, rdx
    jz  fae_no_zero
    mov qword ptr [rdx], 0
fae_no_zero:
    test rcx, rcx
    jz  fae_null
    cmp qword ptr [g_AllocArenaBase], 0
    je  fae_null

    mov r12, rdx
    mov rax, rcx
    add rax, FABRIC_PAGE_BYTES - 1
    jc  fae_null
    shr rax, FABRIC_PAGE_SHIFT
    mov rbx, rax

    lea rcx, [g_AllocLock]
    call AcquireSRWLockExclusive

    mov rsi, qword ptr [g_AllocBitmapBase]
    mov rdi, qword ptr [g_AllocTotalPages]
    cmp rbx, rdi
    ja  fae_unlock_null

    xor r8, r8
    xor r9, r9
fae_scan:
    cmp r9, rdi
    jae fae_unlock_null
    cmp byte ptr [rsi + r9], 0
    jne fae_reset_run
    mov rax, r9
    sub rax, r8
    inc rax
    cmp rax, rbx
    je  fae_found
    inc r9
    jmp fae_scan

fae_reset_run:
    inc r9
    mov r8, r9
    jmp fae_scan

fae_found:
    lea r10, [rsi + r8]
    xor rcx, rcx
fae_mark:
    cmp rcx, rbx
    jae fae_marked
    mov byte ptr [r10 + rcx], 1
    inc rcx
    jmp fae_mark

fae_marked:
    add qword ptr [g_AllocUsedPages], rbx
    mov rax, qword ptr [g_AllocUsedPages]
    cmp rax, qword ptr [g_AllocPeakPages]
    jbe fae_no_peak
    mov qword ptr [g_AllocPeakPages], rax
fae_no_peak:
    inc qword ptr [g_AllocTotalAllocs]

    mov rax, r8
    shl rax, FABRIC_PAGE_SHIFT
    add rax, qword ptr [g_AllocArenaBase]
    mov rsi, rax

    lea rcx, [g_AllocLock]
    call ReleaseSRWLockExclusive

    test r12, r12
    jz  fae_ret
    mov rdx, rbx
    shl rdx, FABRIC_PAGE_SHIFT
    mov qword ptr [r12], rdx
fae_ret:
    mov rax, rsi
    add rsp, 28h
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

fae_unlock_null:
    lea rcx, [g_AllocLock]
    call ReleaseSRWLockExclusive
fae_null:
    xor eax, eax
    add rsp, 28h
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
FabricAllocExtent ENDP

FabricFreeExtent PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    test rcx, rcx
    jz  ffe_fail
    test rdx, rdx
    jz  ffe_fail
    cmp qword ptr [g_AllocArenaBase], 0
    je  ffe_fail

    mov rbx, rcx
    mov rsi, rdx
    test rbx, FABRIC_PAGE_BYTES - 1
    jnz ffe_fail
    sub rbx, qword ptr [g_AllocArenaBase]
    jc  ffe_fail
    shr rbx, FABRIC_PAGE_SHIFT
    add rsi, FABRIC_PAGE_BYTES - 1
    shr rsi, FABRIC_PAGE_SHIFT

    lea rcx, [g_AllocLock]
    call AcquireSRWLockExclusive

    mov rax, rbx
    add rax, rsi
    jc  ffe_unlock_fail
    cmp rax, qword ptr [g_AllocTotalPages]
    ja  ffe_unlock_fail

    mov r8, qword ptr [g_AllocBitmapBase]
    lea r10, [r8 + rbx]
    xor rcx, rcx
ffe_clear:
    cmp rcx, rsi
    jae ffe_cleared
    cmp byte ptr [r10 + rcx], 0
    je  ffe_unlock_fail
    mov byte ptr [r10 + rcx], 0
    inc rcx
    jmp ffe_clear

ffe_cleared:
    sub qword ptr [g_AllocUsedPages], rsi
    inc qword ptr [g_AllocTotalFrees]

    lea rcx, [g_AllocLock]
    call ReleaseSRWLockExclusive
    mov eax, 1
    add rsp, 28h
    pop rsi
    pop rbx
    ret

ffe_unlock_fail:
    lea rcx, [g_AllocLock]
    call ReleaseSRWLockExclusive
ffe_fail:
    xor eax, eax
    add rsp, 28h
    pop rsi
    pop rbx
    ret
FabricFreeExtent ENDP

FabricAllocQueryStats PROC
    test rcx, rcx
    jz  fqs_u
    mov rax, qword ptr [g_AllocTotalPages]
    shl rax, FABRIC_PAGE_SHIFT
    mov qword ptr [rcx], rax
fqs_u:
    test rdx, rdx
    jz  fqs_p
    mov rax, qword ptr [g_AllocUsedPages]
    shl rax, FABRIC_PAGE_SHIFT
    mov qword ptr [rdx], rax
fqs_p:
    test r8, r8
    jz  fqs_done
    mov rax, qword ptr [g_AllocPeakPages]
    shl rax, FABRIC_PAGE_SHIFT
    mov qword ptr [r8], rax
fqs_done:
    ret
FabricAllocQueryStats ENDP

FabricAllocShutdown PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    mov rcx, qword ptr [g_AllocBitmapBase]
    test rcx, rcx
    jz  fas_no_bmp
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
    mov qword ptr [g_AllocBitmapBase], 0
fas_no_bmp:
    mov rcx, qword ptr [g_AllocArenaBase]
    test rcx, rcx
    jz  fas_done
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
    mov qword ptr [g_AllocArenaBase], 0
fas_done:
    mov qword ptr [g_AllocTotalPages], 0
    mov qword ptr [g_AllocUsedPages], 0
    mov eax, 1
    add rsp, 28h
    ret
FabricAllocShutdown ENDP

END
