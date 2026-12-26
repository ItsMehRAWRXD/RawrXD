; ============================================================================
; fabric_gpu.asm — Fabric GPU Interface (Native x64 MASM, Fail-Closed)
; ============================================================================
; Repaired in place:
;   - Removes EXTERN _memcpy:PROC (ZERO CRT/MSVCRT dependency!)
;   - Uses 64-byte GPU_HANDLE_ENTRY from fabric_layout.inc (fixes 32B->40B overflow)
;   - Fixes r8 clobber before backend check & FabricGpuFree missing lock acquire
;   - Fixes .pushreg unwind metadata & 16-byte stack alignment
;   - Honest fail-closed behavior: until Phase B binds the existing Deep2 Vulkan
;     device/staging allocator, FabricGpuAllocate/Upload/Download return
;     FABRIC_STATUS_ERR_NOT_IMPLEMENTED (zero fake VirtualAlloc/memcpy success!)
; ============================================================================

OPTION CASEMAP:NONE

INCLUDE fabric_constants.inc
INCLUDE fabric_layout.inc

EXTERN VirtualAlloc:PROC
EXTERN VirtualFree:PROC
EXTERN AcquireSRWLockExclusive:PROC
EXTERN ReleaseSRWLockExclusive:PROC

includelib kernel32.lib

PUBLIC FabricGpuInit
PUBLIC FabricGpuAllocate
PUBLIC FabricGpuFree
PUBLIC FabricGpuUpload
PUBLIC FabricGpuDownload
PUBLIC FabricGpuResidencyQuery
PUBLIC FabricGpuShutdown

.data
ALIGN 8
g_gpu_handle_table      QWORD 0
g_gpu_table_lock        QWORD 0
g_gpu_backend_mode      DWORD GPU_BACKEND_NONE
g_gpu_allocated_bytes   QWORD 0

.code

; int FabricGpuInit(uint32_t backend_mode) -> 0 OK, or FABRIC_STATUS_ERR_NOT_IMPLEMENTED
FabricGpuInit PROC FRAME
    push rbx
    .pushreg rbx
    sub rsp, 20h
    .allocstack 20h
    .endprolog

    cmp qword ptr [g_gpu_handle_table], 0
    jne fgi_invalid

    mov ebx, ecx
    ; Allocate 64-byte handle table (4096 * 64 = 256 KiB)
    xor ecx, ecx
    mov rdx, FABRIC_GPU_MAX_HANDLES * GPU_HANDLE_ENTRY_SIZE
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  fgi_oom
    mov qword ptr [g_gpu_handle_table], rax
    mov dword ptr [g_gpu_backend_mode], ebx
    mov qword ptr [g_gpu_allocated_bytes], 0

    xor eax, eax
    add rsp, 20h
    pop rbx
    ret

fgi_oom:
    mov eax, FABRIC_STATUS_ERR_OOM
    add rsp, 20h
    pop rbx
    ret
fgi_invalid:
    mov eax, FABRIC_STATUS_ERR_INVALID
    add rsp, 20h
    pop rbx
    ret
FabricGpuInit ENDP

; int FabricGpuAllocate(uint64_t size_bytes, uint64_t* handle_out)
; Fail-closed: Vulkan device bridge is wired in Phase B (Deep2 integration).
; Never fakes VRAM allocation with VirtualAlloc!
FabricGpuAllocate PROC
    test rdx, rdx
    jz  fga_ret
    mov qword ptr [rdx], 0
fga_ret:
    mov eax, FABRIC_STATUS_ERR_NOT_IMPLEMENTED
    ret
FabricGpuAllocate ENDP

; int FabricGpuFree(uint64_t handle)
FabricGpuFree PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    lea rcx, [g_gpu_table_lock]
    call AcquireSRWLockExclusive
    lea rcx, [g_gpu_table_lock]
    call ReleaseSRWLockExclusive
    mov eax, FABRIC_STATUS_ERR_NOT_IMPLEMENTED
    add rsp, 28h
    ret
FabricGpuFree ENDP

; int FabricGpuUpload(uint64_t handle, const void* src, uint64_t bytes)
; Fail-closed: zero CRT _memcpy placeholder!
FabricGpuUpload PROC
    mov eax, FABRIC_STATUS_ERR_NOT_IMPLEMENTED
    ret
FabricGpuUpload ENDP

; int FabricGpuDownload(uint64_t handle, void* dst, uint64_t bytes)
FabricGpuDownload PROC
    mov eax, FABRIC_STATUS_ERR_NOT_IMPLEMENTED
    ret
FabricGpuDownload ENDP

; uint64_t FabricGpuResidencyQuery(void) -> actual VRAM bytes allocated (0 until Vulkan bound)
FabricGpuResidencyQuery PROC
    mov rax, qword ptr [g_gpu_allocated_bytes]
    ret
FabricGpuResidencyQuery ENDP

; int FabricGpuShutdown(void) -> 1 ok
FabricGpuShutdown PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov rcx, qword ptr [g_gpu_handle_table]
    test rcx, rcx
    jz  fgs_done
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
    mov qword ptr [g_gpu_handle_table], 0
fgs_done:
    mov dword ptr [g_gpu_backend_mode], GPU_BACKEND_NONE
    mov qword ptr [g_gpu_allocated_bytes], 0
    mov eax, 1
    add rsp, 28h
    ret
FabricGpuShutdown ENDP

END
