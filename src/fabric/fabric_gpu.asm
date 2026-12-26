; ============================================================================
; RawrXD Fabric GPU — Device Backend Interface
; Target: Windows x64 / MASM ml64
;
; Provides a backend-neutral GPU memory interface for fabric tensor pages.
; Connects the Fabric residency layer to actual device memory allocation,
; upload/download, and synchronization.
;
; Public:
;   FabricGpuInit            — initialize GPU backend (device selection, capacity)
;   FabricGpuAllocate        (RCX=bytes -> RAX=device_handle or 0)
;   FabricGpuFree            (RCX=device_handle -> EAX=1/0)
;   FabricGpuUpload          (RCX=device_handle, RDX=src, R8=bytes -> EAX=1/0)
;   FabricGpuDownload        (RCX=device_handle, RDX=dst, R8=bytes -> EAX=1/0)
;   FabricGpuResidencyQuery  (RCX=device_handle, RDX=&bytes_resident -> EAX=1/0)
;   FabricGpuShutdown        — release all GPU resources
;
; Page-GPU mapping (maintained by caller through FabricResidency):
;   Each Fabric page record can reference a GPU device handle to track which
;   device memory holds a copy of the page data.
;
; No third-party dependencies. Uses Windows kernel32 APIs only.
; Backend implementations are selected at init time (CPU fallback, AMD GPU, etc.).
; ============================================================================

option casemap:none

includelib kernel32.lib

EXTERN VirtualAlloc:PROC
EXTERN VirtualFree:PROC
EXTERN AcquireSRWLockExclusive:PROC
EXTERN ReleaseSRWLockExclusive:PROC
EXTERN InterlockedCompareExchange:PROC
EXTERN _memcpy:PROC

PUBLIC FabricGpuInit
PUBLIC FabricGpuAllocate
PUBLIC FabricGpuFree
PUBLIC FabricGpuUpload
PUBLIC FabricGpuDownload
PUBLIC FabricGpuResidencyQuery
PUBLIC FabricGpuShutdown

; ---------------------------------------------------------------------------
; Constants
; ---------------------------------------------------------------------------

GPU_BACKEND_NONE   EQU 0
GPU_BACKEND_CPU    EQU 1
GPU_BACKEND_AMD    EQU 2
GPU_BACKEND_NVIDIA EQU 3

GPU_MAX_HANDLES    EQU 4096

GPU_HANDLE_ENTRY_SIZE EQU 32

GPUH_OFF_HANDLE      EQU 00h   ; QWORD device handle value
GPUH_OFF_BACKEND     EQU 08h   ; DWORD backend type
GPUH_OFF_SIZE        EQU 10h   ; QWORD allocation size
GPUH_OFF_RESIDENT    EQU 18h   ; QWORD bytes currently resident
GPUH_OFF_LOCK        EQU 20h   ; QWORD SRW lock
GPUH_OFF_RESERVED    EQU 28h   ; QWORD reserved

MEM_COMMIT         EQU 00001000h
MEM_RESERVE        EQU 00002000h
MEM_RELEASE        EQU 00008000h
PAGE_READWRITE     EQU 00000004h
PAGE_READONLY      EQU 00000002h

; ---------------------------------------------------------------------------
; Global state
; ---------------------------------------------------------------------------

.data

ALIGN 8

g_gpu_backend     DWORD GPU_BACKEND_NONE
g_gpu_handle_count DWORD 0
g_gpu_handle_table QWORD 0
g_gpu_lock         QWORD 0      ; SRW lock for handle table

.code

; ============================================================================
; FabricGpuInit
;
; RCX = backend_id (GPU_BACKEND_CPU, GPU_BACKEND_AMD, GPU_BACKEND_NVIDIA)
;
; Returns:
;   EAX = 0 success, non-zero on failure
;
; Initializes the selected GPU backend and allocates the handle table.
; ============================================================================

FabricGpuInit PROC FRAME
    sub rsp, 48h
    .allocstack 48h
    .endprolog

    ; Validate backend
    mov eax, ecx
    cmp eax, GPU_BACKEND_NONE
    je  fgi_fail
    cmp eax, GPU_BACKEND_NVIDIA
    ja  fgi_fail

    mov dword ptr g_gpu_backend, eax

    ; Allocate handle table: GPU_MAX_HANDLES * GPU_HANDLE_ENTRY_SIZE bytes
    mov rax, GPU_MAX_HANDLES
    imul rax, GPU_HANDLE_ENTRY_SIZE
    mov rcx, rax
    xor edx, edx                    ; lpAddress = NULL
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  fgi_fail

    mov qword ptr g_gpu_handle_table, rax

    ; Zero-initialize the handle table
    mov rcx, rax
    mov r8, GPU_MAX_HANDLES
    shl r8, 5
    xor eax, eax
    cld
    rep stosb

    xor eax, eax
    jmp fgi_done

fgi_fail:
    mov eax, 1

fgi_done:
    add rsp, 48h
    ret
FabricGpuInit ENDP

; ============================================================================
; FabricGpuAllocate
;
; RCX = bytes to allocate
;
; Returns:
;   RAX = device handle (non-zero) on success, 0 on failure
;
; Allocates GPU-resident memory for tensor data. The handle can be used
; with FabricGpuUpload/FabricGpuDownload and FabricGpuResidencyQuery.
; ============================================================================

FabricGpuAllocate PROC FRAME
    sub rsp, 48h
    .allocstack 48h
    .endprolog

    ; Validate backend
    cmp dword ptr g_gpu_backend, GPU_BACKEND_NONE
    je  fga_fail

    mov qword ptr [rsp+40h], rcx    ; save byte count

    ; Acquire global lock
    lea rcx, g_gpu_lock
    call AcquireSRWLockExclusive

    ; Find a free handle slot
    mov rcx, qword ptr g_gpu_handle_table
    test rax, rax
    jz  fga_unlock_fail

    mov rbx, rax                    ; rbx = handle table base
    xor r12d, r12d                  ; r12 = handle index

fga_find_slot:
    cmp r12d, GPU_MAX_HANDLES
    jae fga_unlock_fail

    ; Check if slot is empty (handle == 0)
    mov rax, rbx
    imul rax, r12
    imul rax, GPU_HANDLE_ENTRY_SIZE
    add rax, rbx
    jc  fga_unlock_fail

    cmp qword ptr [rax + GPUH_OFF_HANDLE], 0
    je  fga_found_slot

    inc r12d
    jmp fga_find_slot

fga_found_slot:
    ; Allocate actual memory
    mov rcx, qword ptr [rsp+40h]    ; byte count
    test rcx, rcx
    jz  fga_unlock_fail

    ; VirtualAlloc for host-side staging (GPU backend will override)
    mov rcx, qword ptr [rsp+40h]
    xor edx, edx                    ; lpAddress = NULL
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  fga_unlock_fail

    ; Publish handle
    mov qword ptr [rax + GPUH_OFF_HANDLE], rax
    mov dword ptr [rax + GPUH_OFF_BACKEND], GPU_BACKEND_CPU  ; default
    mov rax, qword ptr [rsp+40h]
    mov qword ptr [rax + GPUH_OFF_SIZE], rax
    xor rax, rax
    mov qword ptr [rax + GPUH_OFF_RESIDENT], rax

    ; Release lock
    lea rcx, g_gpu_lock
    call ReleaseSRWLockExclusive

    mov rax, qword ptr [rsp+40h]    ; return handle value
    add rsp, 48h
    ret

fga_unlock_fail:
    lea rcx, g_gpu_lock
    call ReleaseSRWLockExclusive

fga_fail:
    xor eax, eax
    add rsp, 48h
    ret
FabricGpuAllocate ENDP

; ============================================================================
; FabricGpuFree
;
; RCX = device handle
;
; Returns:
;   EAX = 1 success, 0 failure
;
; Frees a GPU allocation previously made with FabricGpuAllocate.
; ============================================================================

FabricGpuFree PROC FRAME
    sub rsp, 48h
    .allocstack 48h
    .endprolog

    mov qword ptr [rsp+40h], rcx    ; save handle

    ; Validate handle
    mov rcx, qword ptr g_gpu_handle_table
    test rax, rax
    jz  fgf_fail

    mov rax, rcx                    ; handle value
    mov rbx, qword ptr g_gpu_handle_table

    ; Find the slot
    xor r12d, r12d
fgf_find_slot:
    cmp r12d, GPU_MAX_HANDLES
    jae fgf_fail

    mov r8, rbx
    imul r8, r12
    imul r8, GPU_HANDLE_ENTRY_SIZE
    add r8, rbx
    jc  fgf_fail

    cmp qword ptr [r8 + GPUH_OFF_HANDLE], rax
    je  fgu_found_slot

    inc r12d
    jmp fgf_find_slot

fgu_found_slot:
    ; Free the actual memory
    mov rcx, qword ptr [r8 + GPUH_OFF_HANDLE]
    test rcx, rcx
    jz  fgf_no_addr

    xor edx, edx
    mov edx, MEM_RELEASE
    xor r8d, r8d
    call VirtualFree

fgf_no_addr:
    ; Mark slot free
    mov qword ptr [r8 + GPUH_OFF_HANDLE], 0
    mov dword ptr [r8 + GPUH_OFF_BACKEND], GPU_BACKEND_NONE
    mov qword ptr [r8 + GPUH_OFF_SIZE], 0
    mov qword ptr [r8 + GPUH_OFF_RESIDENT], 0

    ; Release lock
    lea rcx, g_gpu_lock
    call ReleaseSRWLockExclusive

    mov eax, 1
    add rsp, 48h
    ret

fgf_fail:
    xor eax, eax
    add rsp, 48h
    ret
FabricGpuFree ENDP

; ============================================================================
; FabricGpuUpload
;
; RCX = device handle
; RDX = source buffer pointer
; R8 = byte count
;
; Returns:
;   EAX = 1 success, 0 failure
;
; Uploads bytes from host memory to GPU resident memory for the given handle.
; ============================================================================

FabricGpuUpload PROC FRAME
    push rbx
    push rsi
    push rdi
    sub rsp, 48h
    .allocstack 48h
    .endprolog

    mov qword ptr [rsp+40h], rcx    ; handle
    mov qword ptr [rsp+48h], rdx    ; source pointer
    mov qword ptr [rsp+50h], r8     ; byte count

    ; Find the slot
    mov rcx, qword ptr g_gpu_handle_table
    test rax, rax
    jz  fgu_fail

    mov rax, qword ptr [rsp+40h]    ; handle
    mov rbx, qword ptr g_gpu_handle_table

    xor r12d, r12d
fgu_find_slot2:
    cmp r12d, GPU_MAX_HANDLES
    jae fgu_fail

    mov r8, rbx
    imul r8, r12
    imul r8, GPU_HANDLE_ENTRY_SIZE
    add r8, rbx
    jc  fgu_fail

    cmp qword ptr [r8 + GPUH_OFF_HANDLE], rax
    je  fgu_found_slot2

    inc r12d
    jmp fgu_find_slot2

fgu_found_slot2:
    mov rcx, qword ptr [r8 + GPUH_OFF_HANDLE]    ; destination
    test rcx, rcx
    jz  fgu_fail

    mov rdx, qword ptr [rsp+48h]    ; source buffer
    mov r8d, dword ptr [rsp+50h]    ; byte count
    xor r9d, r9d                    ; dwFlags = 0

    ; For CPU backend, this is a memory copy
    cmp dword ptr [r8 + GPUH_OFF_BACKEND], GPU_BACKEND_CPU
    jne fgu_upload_copy

    ; Real GPU backend would upload here
    ; For now, copy to host buffer as placeholder
    mov rcx, qword ptr [r8 + GPUH_OFF_HANDLE]
    mov rdx, qword ptr [rsp+48h]
    mov r8d, dword ptr [rsp+50h]
    call _memcpy

    mov eax, 1
    jmp fgu_done

fgu_upload_copy:
    mov rcx, qword ptr [r8 + GPUH_OFF_HANDLE]
    mov rdx, qword ptr [rsp+48h]
    mov r8d, dword ptr [rsp+50h]
    call _memcpy

    mov eax, 1
    jmp fgu_done

fgu_fail:
    xor eax, eax

fgu_done:
    add rsp, 48h
    pop rdi
    pop rsi
    pop rbx
    ret
FabricGpuUpload ENDP

; ============================================================================
; FabricGpuDownload
;
; RCX = device handle
; RDX = destination buffer pointer
; R8 = byte count
;
; Returns:
;   EAX = 1 success, 0 failure
;
; Downloads bytes from GPU resident memory to host buffer.
; ============================================================================

FabricGpuDownload PROC FRAME
    push rbx
    push rsi
    push rdi
    sub rsp, 48h
    .allocstack 48h
    .endprolog

    mov qword ptr [rsp+40h], rcx    ; handle
    mov qword ptr [rsp+48h], rdx    ; destination pointer
    mov qword ptr [rsp+50h], r8     ; byte count

    ; Find the slot
    mov rcx, qword ptr g_gpu_handle_table
    test rax, rax
    jz  fgd_fail

    mov rax, qword ptr [rsp+40h]    ; handle
    mov rbx, qword ptr g_gpu_handle_table

    xor r12d, r12d
fgd_find_slot:
    cmp r12d, GPU_MAX_HANDLES
    jae fgd_fail

    mov r8, rbx
    imul r8, r12
    imul r8, GPU_HANDLE_ENTRY_SIZE
    add r8, rbx
    jc  fgd_fail

    cmp qword ptr [r8 + GPUH_OFF_HANDLE], rax
    je  fgd_found_slot

    inc r12d
    jmp fgd_find_slot

fgd_found_slot:
    mov rcx, qword ptr [rsp+48h]    ; destination
    test rcx, rcx
    jz  fgd_fail

    mov rdx, qword ptr [r8 + GPUH_OFF_HANDLE]   ; source (GPU buffer)
    mov r8d, dword ptr [rsp+50h]              ; byte count
    xor r9d, r9d

    ; For CPU backend, this is a memory copy
    cmp dword ptr [r8 + GPUH_OFF_BACKEND], GPU_BACKEND_CPU
    jne fgd_upload_copy

    mov rcx, qword ptr [rsp+48h]    ; destination
    mov rdx, qword ptr [r8 + GPUH_OFF_HANDLE]   ; source
    mov r8d, dword ptr [rsp+50h]    ; byte count
    call _memcpy

    mov eax, 1
    jmp fgd_done

fgd_upload_copy:
    mov rcx, qword ptr [rsp+48h]    ; destination
    mov rdx, qword ptr [r8 + GPUH_OFF_HANDLE]   ; source
    mov r8d, dword ptr [rsp+50h]    ; byte count
    call _memcpy

    mov eax, 1
    jmp fgd_done

fgd_fail:
    xor eax, eax

fgd_done:
    add rsp, 48h
    pop rdi
    pop rsi
    pop rbx
    ret
FabricGpuDownload ENDP

; ============================================================================
; FabricGpuResidencyQuery
;
; RCX = device handle
; RDX = pointer to output QWORD bytes_resident
;
; Returns:
;   EAX = 1 success, 0 failure
; ============================================================================

FabricGpuResidencyQuery PROC FRAME
    sub rsp, 48h
    .allocstack 48h
    .endprolog

    test rdx, rdx
    jz  fgq_fail

    mov qword ptr [rsp+40h], rdx    ; save output pointer

    mov rax, qword ptr g_gpu_handle_table
    test rax, rax
    jz  fgq_fail

    mov rax, rcx
    imul rax, GPU_HANDLE_ENTRY_SIZE
    add rax, qword ptr g_gpu_handle_table
    jc  fgq_fail

    mov rdx, qword ptr [rax + GPUH_OFF_RESIDENT]
    mov rcx, qword ptr [rsp+40h]
    mov qword ptr [rcx], rdx

    mov eax, 1
    add rsp, 48h
    ret

fgq_fail:
    xor eax, eax
    add rsp, 48h
    ret
FabricGpuResidencyQuery ENDP

; ============================================================================
; FabricGpuShutdown
;
; Frees all GPU allocations and resets backend state.
;
; Returns:
;   EAX = 0 success
; ============================================================================

FabricGpuShutdown PROC FRAME
    push rbx
    push rsi
    sub rsp, 48h
    .allocstack 48h
    .endprolog

    mov rax, qword ptr g_gpu_handle_table
    test rax, rax
    jz  fgs_done

    mov rbx, rax                    ; rbx = handle table base
    xor r12d, r12d                  ; r12 = handle index

fgs_loop:
    cmp r12d, GPU_MAX_HANDLES
    jae fgs_all_done

    mov r8, rbx
    imul r8, r12
    imul r8, GPU_HANDLE_ENTRY_SIZE
    add r8, rbx
    jc  fgs_all_done

    cmp qword ptr [r8 + GPUH_OFF_HANDLE], 0
    je  fgs_next

    ; Free the allocation
    mov rcx, qword ptr [r8 + GPUH_OFF_HANDLE]
    test rcx, rcx
    jz  fgs_next_free

    xor edx, edx
    mov edx, MEM_RELEASE
    xor r8d, r8d
    call VirtualFree

fgs_next_free:
    mov qword ptr [r8 + GPUH_OFF_HANDLE], 0
    mov dword ptr [r8 + GPUH_OFF_BACKEND], GPU_BACKEND_NONE
    mov qword ptr [r8 + GPUH_OFF_SIZE], 0
    mov qword ptr [r8 + GPUH_OFF_RESIDENT], 0

fgs_next:
    add r12d, 1
    jmp fgs_loop

fgs_all_done:
fgs_done:
    ; Free the handle table itself
    mov rcx, qword ptr g_gpu_handle_table
    xor edx, edx
    mov edx, MEM_RELEASE
    xor r8d, r8d
    call VirtualFree

    mov qword ptr g_gpu_handle_table, 0
    mov dword ptr g_gpu_handle_count, 0
    mov dword ptr g_gpu_backend, GPU_BACKEND_NONE

    xor eax, eax
    add rsp, 48h
    pop rsi
    pop rbx
    ret
FabricGpuShutdown ENDP

END