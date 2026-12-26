; ============================================================================
; nu_combiner_router.asm -- NU Combiner V1 Router (NEW-DEFINED, x64 MASM)
; ============================================================================
; Deterministic backend routing over Fabric logical extents.
; Never silently fabricates GPU execution when GPU backend is unavailable.
; Zero CRT / Qt / Python dependencies.
; ============================================================================
OPTION CASEMAP:NONE

INCLUDE ..\fabric\fabric_constants.inc
INCLUDE ..\fabric\fabric_layout.inc
INCLUDE nu_combiner_contract.inc

EXTERN FabricResolveLogical:PROC

PUBLIC NuCombinerRoute

.code

; ============================================================================
; int NuCombinerRoute(uint64_t logical_start, uint64_t length,
;                     uint32_t preferred_backend, uint32_t flags,
;                     NU_ROUTE_DECISION* out_64b)
; 5th arg out_64b at [entry_rsp + 28h].
; Entry RSP = 8 mod 16. 5 pushes (40B) + 40h (64B) = 104B -> RSP 0 mod 16.
; [entry_rsp + 28h] = [rsp + 68h + 28h] = [rsp + 90h].
;   [rsp+20h] DWORD resolved_slot
;   [rsp+28h] QWORD resolved_offset
; ============================================================================
NuCombinerRoute PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    push    r13
    .pushreg r13
    sub     rsp, 40h
    .allocstack 40h
    .endprolog

    mov     rdi, qword ptr [rsp + 90h]      ; out_64b
    test    rdi, rdi
    jz      ncr_inv

    mov     r12, rcx                        ; logical_start
    mov     r13, rdx                        ; length
    mov     esi, r8d                        ; preferred_backend
    mov     ebx, r9d                        ; flags

    ; Zero output 64 bytes
    xor     eax, eax
    mov     qword ptr [rdi + 00h], rax
    mov     qword ptr [rdi + 08h], rax
    mov     qword ptr [rdi + 10h], r12
    mov     qword ptr [rdi + 18h], r13
    mov     qword ptr [rdi + 20h], rax
    mov     dword ptr [rdi + NURT_OFF_FLAGS], ebx
    mov     qword ptr [rdi + 30h], rax
    mov     qword ptr [rdi + 38h], rax

    ; Validate length > 0 and [logical_start, logical_start+length) <= 3200 GiB
    test    r13, r13
    jz      ncr_oob
    mov     rax, r12
    add     rax, r13
    jc      ncr_oob
    mov     rcx, FABRIC_CAPACITY_BYTES
    cmp     rax, rcx
    ja      ncr_oob

    ; Verify logical range is backed by a mapped shard extent
    mov     rcx, r12
    mov     rdx, r13
    lea     r8, [rsp + 20h]
    lea     r9, [rsp + 28h]
    call    FabricResolveLogical
    cmp     eax, FABRIC_STATUS_OK
    jne     ncr_unmapped

    ; Compute chunk count = ceil(length / FABRIC_TENSOR_IO_CHUNK)
    mov     rax, r13
    add     rax, FABRIC_TENSOR_IO_CHUNK - 1
    shr     rax, 16                         ; / 65536
    mov     qword ptr [rdi + NURT_OFF_EST_CHUNKS], rax
    mov     dword ptr [rdi + NURT_OFF_MAX_CHUNK], FABRIC_TENSOR_IO_CHUNK
    mov     eax, dword ptr [rsp + 20h]
    mov     dword ptr [rdi + NURT_OFF_SHARD_SLOT], eax

    ; Deterministic backend selection (NEW-DEFINED Contract V1)
    cmp     esi, NU_BACKEND_GPU_VULKAN
    jne     ncr_pick_cpu

    ; GPU backend in Fabric is currently GPU_BACKEND_CPU_DISABLED
    test    ebx, NU_ROUTE_FLAG_STRICT_GPU
    jnz     ncr_strict_gpu_fail

    mov     dword ptr [rdi + NURT_OFF_BACKEND_ID], NU_BACKEND_CPU_FABRIC
    mov     dword ptr [rdi + NURT_OFF_REASON_CODE], NU_REASON_GPU_FALLBACK_CPU
    mov     dword ptr [rdi + NURT_OFF_STATUS], FABRIC_STATUS_OK
    xor     eax, eax
    jmp     ncr_done

ncr_strict_gpu_fail:
    mov     dword ptr [rdi + NURT_OFF_BACKEND_ID], NU_BACKEND_UNAVAILABLE
    mov     dword ptr [rdi + NURT_OFF_REASON_CODE], NU_REASON_GPU_STRICT_REJECTED
    mov     dword ptr [rdi + NURT_OFF_STATUS], FABRIC_STATUS_ERR_NOT_IMPLEMENTED
    mov     eax, FABRIC_STATUS_ERR_NOT_IMPLEMENTED
    jmp     ncr_done

ncr_pick_cpu:
    mov     dword ptr [rdi + NURT_OFF_BACKEND_ID], NU_BACKEND_CPU_FABRIC
    mov     dword ptr [rdi + NURT_OFF_REASON_CODE], NU_REASON_CPU_DEFAULT
    mov     dword ptr [rdi + NURT_OFF_STATUS], FABRIC_STATUS_OK
    xor     eax, eax
    jmp     ncr_done

ncr_unmapped:
    mov     dword ptr [rdi + NURT_OFF_BACKEND_ID], NU_BACKEND_UNAVAILABLE
    mov     dword ptr [rdi + NURT_OFF_REASON_CODE], NU_REASON_UNMAPPED_RANGE
    mov     dword ptr [rdi + NURT_OFF_STATUS], eax
    jmp     ncr_done

ncr_oob:
    mov     dword ptr [rdi + NURT_OFF_BACKEND_ID], NU_BACKEND_UNAVAILABLE
    mov     dword ptr [rdi + NURT_OFF_REASON_CODE], NU_REASON_OUT_OF_BOUNDS
    mov     dword ptr [rdi + NURT_OFF_STATUS], FABRIC_STATUS_ERR_INVALID
    mov     eax, FABRIC_STATUS_ERR_INVALID
    jmp     ncr_done

ncr_inv:
    mov     eax, FABRIC_STATUS_ERR_INVALID

ncr_done:
    add     rsp, 40h
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
NuCombinerRoute ENDP

END
