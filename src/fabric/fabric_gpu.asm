; ============================================================================
; RawrXD Fabric GPU - Device Backend Interface
; Target: Windows x64 / MASM ml64
;
; Backend-neutral memory interface for fabric tensor pages. The only
; implemented backend is host memory; every accepted backend id is served
; by host allocations.
;
; Public:
;   FabricGpuInit            (RCX=backend_id -> EAX=0 ok)
;   FabricGpuAllocate        (RCX=bytes -> RAX=device_handle or 0)
;   FabricGpuFree            (RCX=device_handle -> EAX=1/0)
;   FabricGpuUpload          (RCX=device_handle, RDX=src, R8=bytes -> EAX=1/0)
;   FabricGpuDownload        (RCX=device_handle, RDX=dst, R8=bytes -> EAX=1/0)
;   FabricGpuResidencyQuery  (RCX=device_handle, RDX=&bytes_resident -> EAX=1/0)
;   FabricGpuShutdown        -> EAX=0
;
; No third-party dependencies. Uses Windows kernel32 APIs only.
; ============================================================================

option casemap:none

includelib kernel32.lib

EXTERN VirtualAlloc:PROC
EXTERN VirtualFree:PROC
EXTERN AcquireSRWLockExclusive:PROC
EXTERN ReleaseSRWLockExclusive:PROC
EXTERN FabricMemoryCopy:PROC

PUBLIC FabricGpuInit
PUBLIC FabricGpuAllocate
PUBLIC FabricGpuFree
PUBLIC FabricGpuUpload
PUBLIC FabricGpuDownload
PUBLIC FabricGpuResidencyQuery
PUBLIC FabricGpuShutdown

GPU_BACKEND_NONE   EQU 0
GPU_BACKEND_CPU    EQU 1
GPU_BACKEND_NVIDIA EQU 3
GPU_MAX_HANDLES    EQU 4096
GPU_ENTRY_BYTES    EQU 32
GPUH_OFF_HANDLE    EQU 00h
GPUH_OFF_BACKEND   EQU 08h
GPUH_OFF_SIZE      EQU 10h
GPUH_OFF_RESIDENT  EQU 18h

MEM_COMMIT_RESERVE EQU 3000h
MEM_RELEASE        EQU 8000h
PAGE_READWRITE     EQU 4

PROLOGUE MACRO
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
ENDM

EPILOGUE MACRO
    add rsp, 28h
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
ENDM

.data
ALIGN 8
g_gpu_handle_table QWORD 0
g_gpu_lock         QWORD 0
g_gpu_backend      DWORD GPU_BACKEND_NONE

.code

; GpuFind(handle) -> entry or 0. Caller holds g_gpu_lock.
GpuFind PROC PRIVATE
    xor eax, eax
    test rcx, rcx
    jz gf_done
    mov r10, qword ptr g_gpu_handle_table
    test r10, r10
    jz gf_done
    mov r11d, GPU_MAX_HANDLES
gf_loop:
    cmp qword ptr [r10+GPUH_OFF_HANDLE], rcx
    je gf_hit
    add r10, GPU_ENTRY_BYTES
    dec r11d
    jnz gf_loop
    ret
gf_hit:
    mov rax, r10
gf_done:
    ret
GpuFind ENDP

FabricGpuInit PROC FRAME
    PROLOGUE
    cmp ecx, GPU_BACKEND_CPU
    jb fgi_fail
    cmp ecx, GPU_BACKEND_NVIDIA
    ja fgi_fail
    cmp qword ptr g_gpu_handle_table, 0
    jne fgi_fail
    xor ecx, ecx
    mov edx, GPU_MAX_HANDLES * GPU_ENTRY_BYTES
    mov r8d, MEM_COMMIT_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz fgi_fail
    mov qword ptr g_gpu_handle_table, rax
    mov dword ptr g_gpu_backend, GPU_BACKEND_CPU
    xor eax, eax
    jmp fgi_done
fgi_fail:
    mov eax, 1
fgi_done:
    EPILOGUE
FabricGpuInit ENDP

FabricGpuAllocate PROC FRAME
    PROLOGUE
    mov rsi, rcx                      ; bytes
    xor edi, edi                      ; result
    test rsi, rsi
    jz fga_done
    lea rcx, g_gpu_lock
    call AcquireSRWLockExclusive
    mov rbx, qword ptr g_gpu_handle_table
    test rbx, rbx
    jz fga_unlock
    mov r12d, GPU_MAX_HANDLES
fga_scan:
    cmp qword ptr [rbx+GPUH_OFF_HANDLE], 0
    je fga_slot
    add rbx, GPU_ENTRY_BYTES
    dec r12d
    jnz fga_scan
    jmp fga_unlock
fga_slot:
    xor ecx, ecx
    mov rdx, rsi
    mov r8d, MEM_COMMIT_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz fga_unlock
    mov rdi, rax
    mov qword ptr [rbx+GPUH_OFF_HANDLE], rax
    mov qword ptr [rbx+GPUH_OFF_BACKEND], GPU_BACKEND_CPU
    mov qword ptr [rbx+GPUH_OFF_SIZE], rsi
    mov qword ptr [rbx+GPUH_OFF_RESIDENT], 0
fga_unlock:
    lea rcx, g_gpu_lock
    call ReleaseSRWLockExclusive
fga_done:
    mov rax, rdi
    EPILOGUE
FabricGpuAllocate ENDP

FabricGpuFree PROC FRAME
    PROLOGUE
    mov rsi, rcx
    xor edi, edi
    lea rcx, g_gpu_lock
    call AcquireSRWLockExclusive
    mov rcx, rsi
    call GpuFind
    test rax, rax
    jz fgf_unlock
    mov rbx, rax
    mov rcx, rsi
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
    test eax, eax
    jz fgf_unlock
    xor eax, eax
    mov qword ptr [rbx+GPUH_OFF_HANDLE], rax
    mov qword ptr [rbx+GPUH_OFF_BACKEND], rax
    mov qword ptr [rbx+GPUH_OFF_SIZE], rax
    mov qword ptr [rbx+GPUH_OFF_RESIDENT], rax
    mov edi, 1
fgf_unlock:
    lea rcx, g_gpu_lock
    call ReleaseSRWLockExclusive
    mov eax, edi
    EPILOGUE
FabricGpuFree ENDP

; GpuCopy(handle, host, bytes, upload) -> 1/0
GpuCopy PROC PRIVATE FRAME
    PROLOGUE
    mov rbx, rcx
    mov rsi, rdx
    mov rdi, r8
    mov r12, r9
    test rsi, rsi
    jz gc_fail
    lea rcx, g_gpu_lock
    call AcquireSRWLockExclusive
    mov rcx, rbx
    call GpuFind
    test rax, rax
    jz gc_unlock_fail
    cmp rdi, qword ptr [rax+GPUH_OFF_SIZE]
    ja gc_unlock_fail
    mov r8, rdi
    test r12, r12
    jz gc_down
    mov qword ptr [rax+GPUH_OFF_RESIDENT], rdi
    mov rcx, rbx
    mov rdx, rsi
    jmp gc_copy
gc_down:
    mov rcx, rsi
    mov rdx, rbx
gc_copy:
    call FabricMemoryCopy
    mov ebx, 1
    jmp gc_unlock
gc_unlock_fail:
    xor ebx, ebx
gc_unlock:
    lea rcx, g_gpu_lock
    call ReleaseSRWLockExclusive
    mov eax, ebx
    jmp gc_done
gc_fail:
    xor eax, eax
gc_done:
    EPILOGUE
GpuCopy ENDP

FabricGpuUpload PROC
    mov r9d, 1
    jmp GpuCopy
FabricGpuUpload ENDP

FabricGpuDownload PROC
    xor r9d, r9d
    jmp GpuCopy
FabricGpuDownload ENDP

FabricGpuResidencyQuery PROC FRAME
    PROLOGUE
    mov rbx, rcx
    mov rsi, rdx
    xor edi, edi
    test rsi, rsi
    jz fgq_done
    lea rcx, g_gpu_lock
    call AcquireSRWLockExclusive
    mov rcx, rbx
    call GpuFind
    test rax, rax
    jz fgq_unlock
    mov rax, qword ptr [rax+GPUH_OFF_RESIDENT]
    mov qword ptr [rsi], rax
    mov edi, 1
fgq_unlock:
    lea rcx, g_gpu_lock
    call ReleaseSRWLockExclusive
fgq_done:
    mov eax, edi
    EPILOGUE
FabricGpuResidencyQuery ENDP

FabricGpuShutdown PROC FRAME
    PROLOGUE
    lea rcx, g_gpu_lock
    call AcquireSRWLockExclusive
    mov rbx, qword ptr g_gpu_handle_table
    test rbx, rbx
    jz fgs_done
    mov rsi, rbx
    mov edi, GPU_MAX_HANDLES
fgs_loop:
    mov rcx, qword ptr [rsi+GPUH_OFF_HANDLE]
    test rcx, rcx
    jz fgs_next
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
fgs_next:
    add rsi, GPU_ENTRY_BYTES
    dec edi
    jnz fgs_loop
    mov rcx, rbx
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
    mov qword ptr g_gpu_handle_table, 0
    mov dword ptr g_gpu_backend, GPU_BACKEND_NONE
fgs_done:
    lea rcx, g_gpu_lock
    call ReleaseSRWLockExclusive
    xor eax, eax
    EPILOGUE
FabricGpuShutdown ENDP

END
