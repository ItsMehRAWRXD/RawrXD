; ============================================================================
; nu_combiner_router.asm -- NU Combiner V1 Router on FabricSpace
;
; NuCombinerRoute(logical_start, length, preferred_backend, flags, out)
; Fabric has no device backend, so GPU requests either fall back to CPU with
; NU_REASON_GPU_FALLBACK_CPU or fail with NU_ROUTE_FLAG_STRICT_GPU.
; ============================================================================
OPTION CASEMAP:NONE
INCLUDE nu_combiner_contract.inc

EXTERN FabricValidateRange:PROC
EXTERN NuCombinerResolveLogical:PROC

PUBLIC NuCombinerRoute

.code

NuCombinerRoute PROC FRAME
    NU_ENTER
    mov rdi, qword ptr [rsp+NU_ARG5]
    test rdi, rdi
    jz ro_null
    mov r12, rcx
    mov r13, rdx
    mov esi, r8d
    mov ebx, r9d
    NU_ZERO64 rdi
    mov qword ptr [rdi+NURT_OFF_LOGICAL_START], r12
    mov qword ptr [rdi+NURT_OFF_LENGTH], r13
    mov dword ptr [rdi+NURT_OFF_FLAGS], ebx

    test r13, r13
    jz ro_oob
    mov rcx, r12
    mov rdx, r13
    call FabricValidateRange
    test eax, eax
    jz ro_oob

    cmp esi, NU_BACKEND_GPU_VULKAN
    ja ro_req
    test ebx, NOT NU_ROUTE_FLAG_STRICT_GPU
    jnz ro_req

    mov rcx, r12
    mov rdx, r13
    lea r8, [rsp+40h]
    xor r9d, r9d
    call NuCombinerResolveLogical
    test eax, eax
    jnz ro_unm

    mov rax, r13
    add rax, NU_CHUNK_BYTES - 1
    shr rax, 16
    mov qword ptr [rdi+NURT_OFF_EST_CHUNKS], rax
    mov dword ptr [rdi+NURT_OFF_MAX_CHUNK], NU_CHUNK_BYTES
    mov eax, dword ptr [rsp+40h]
    mov dword ptr [rdi+NURT_OFF_SHARD_SLOT], eax

    cmp esi, NU_BACKEND_GPU_VULKAN
    je ro_gpu
    test ebx, NU_ROUTE_FLAG_STRICT_GPU
    jnz ro_req
    mov dword ptr [rdi+NURT_OFF_BACKEND_ID], NU_BACKEND_CPU_FABRIC
    mov dword ptr [rdi+NURT_OFF_REASON_CODE], NU_REASON_CPU_DEFAULT
    xor eax, eax
    NU_LEAVE
ro_gpu:
    test ebx, NU_ROUTE_FLAG_STRICT_GPU
    jnz ro_strict
    mov dword ptr [rdi+NURT_OFF_BACKEND_ID], NU_BACKEND_CPU_FABRIC
    mov dword ptr [rdi+NURT_OFF_REASON_CODE], NU_REASON_GPU_FALLBACK_CPU
    xor eax, eax
    NU_LEAVE
ro_strict:
    mov dword ptr [rdi+NURT_OFF_REASON_CODE], NU_REASON_GPU_STRICT_REJECTED
    mov eax, NU_STATUS_NOT_IMPLEMENTED
    jmp ro_fail
ro_unm:
    mov dword ptr [rdi+NURT_OFF_REASON_CODE], NU_REASON_UNMAPPED_RANGE
    jmp ro_fail
ro_oob:
    mov dword ptr [rdi+NURT_OFF_REASON_CODE], NU_REASON_OUT_OF_BOUNDS
    mov eax, NU_STATUS_INVALID
    jmp ro_fail
ro_req:
    mov dword ptr [rdi+NURT_OFF_REASON_CODE], NU_REASON_INVALID_REQUEST
    mov eax, NU_STATUS_INVALID
ro_fail:
    mov dword ptr [rdi+NURT_OFF_STATUS], eax
    NU_LEAVE
ro_null:
    mov eax, NU_STATUS_INVALID
    NU_LEAVE
NuCombinerRoute ENDP

END
