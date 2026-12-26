; ============================================================================
; nu_combiner_dispatch.asm -- NU Combiner V1 Dispatcher (NEW-DEFINED, x64 MASM)
; ============================================================================
; Submits validated read requests through FabricTensorReadLogical, preserves
; request identity and completion status, and hashes payload with CNG SHA-256.
; Fails closed on unmapped ranges or invalid buffers.
; Zero CRT / Qt / Python dependencies.
; ============================================================================
OPTION CASEMAP:NONE

INCLUDE ..\fabric\fabric_constants.inc
INCLUDE ..\fabric\fabric_layout.inc
INCLUDE nu_combiner_contract.inc

EXTERN FabricTensorReadLogical:PROC
EXTERN FabricComputeSHA256:PROC

PUBLIC NuCombinerDispatch

.code

; ============================================================================
; int NuCombinerDispatch(const NU_DISPATCH_REQ* req_64b,
;                        NU_DISPATCH_COMPLETION* comp_64b)
; Returns FABRIC_STATUS_OK (0) or error code (also stored in comp.status).
; Entry RSP = 8 mod 16. 3 pushes (24B) + 30h (48B) = 72B -> RSP 0 mod 16.
;   [rsp+20h] QWORD bytes_read
; ============================================================================
NuCombinerDispatch PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    sub     rsp, 30h
    .allocstack 30h
    .endprolog

    test    rcx, rcx
    jz      ncd_inv_no_comp
    test    rdx, rdx
    jz      ncd_inv_no_comp

    mov     rsi, rcx                        ; req
    mov     rdi, rdx                        ; comp

    ; Zero completion record & preserve req_id
    xor     eax, eax
    xor     ecx, ecx
ncd_z:
    mov     qword ptr [rdi + rcx*8], rax
    inc     ecx
    cmp     ecx, 8
    jb      ncd_z

    mov     rax, qword ptr [rsi + NUDR_OFF_REQ_ID]
    mov     qword ptr [rdi + NUDC_OFF_REQ_ID], rax

    ; Validate dst_buf and length > 0 (and <= 32-bit for single-shot SHA-256)
    mov     rbx, qword ptr [rsi + NUDR_OFF_LENGTH]
    test    rbx, rbx
    jz      ncd_inv
    mov     rax, 0FFFFFFFFh
    cmp     rbx, rax
    ja      ncd_inv
    mov     rdx, qword ptr [rsi + NUDR_OFF_DST_BUF]
    test    rdx, rdx
    jz      ncd_inv

    ; If route_ptr supplied, verify route status == OK and backend == CPU_FABRIC
    mov     rax, qword ptr [rsi + NUDR_OFF_ROUTE_PTR]
    test    rax, rax
    jz      ncd_do_read
    mov     ecx, dword ptr [rax + NURT_OFF_STATUS]
    cmp     ecx, FABRIC_STATUS_OK
    jne     ncd_route_err
    cmp     dword ptr [rax + NURT_OFF_BACKEND_ID], NU_BACKEND_CPU_FABRIC
    jne     ncd_not_impl

ncd_do_read:
    mov     qword ptr [rsp + 20h], 0
    mov     rcx, qword ptr [rsi + NUDR_OFF_LOGICAL_START]
    mov     rdx, qword ptr [rsi + NUDR_OFF_DST_BUF]
    mov     r8, rbx
    lea     r9, [rsp + 20h]
    call    FabricTensorReadLogical
    cmp     eax, FABRIC_STATUS_OK
    jne     ncd_fail_status

    ; Verify exact bytes_read == length
    mov     rax, qword ptr [rsp + 20h]
    cmp     rax, rbx
    jne     ncd_io_err

    ; Hash payload via CNG SHA-256
    mov     rcx, qword ptr [rsi + NUDR_OFF_DST_BUF]
    mov     edx, ebx
    lea     r8, [rdi + NUDC_OFF_DIGEST32]
    call    FabricComputeSHA256
    test    eax, eax
    jz      ncd_io_err

    ; Populate completion
    mov     dword ptr [rdi + NUDC_OFF_STATUS], FABRIC_STATUS_OK
    mov     dword ptr [rdi + NUDC_OFF_BACKEND_ID], NU_BACKEND_CPU_FABRIC
    mov     qword ptr [rdi + NUDC_OFF_BYTES_READ], rbx
    mov     rax, rbx
    add     rax, FABRIC_TENSOR_IO_CHUNK - 1
    shr     rax, 16
    mov     qword ptr [rdi + NUDC_OFF_CHUNKS_DONE], rax
    xor     eax, eax
    jmp     ncd_done

ncd_route_err:
    mov     eax, ecx
    jmp     ncd_fail_status

ncd_not_impl:
    mov     eax, FABRIC_STATUS_ERR_NOT_IMPLEMENTED
    jmp     ncd_fail_status

ncd_io_err:
    mov     eax, FABRIC_STATUS_ERR_IO
    jmp     ncd_fail_status

ncd_inv:
    mov     eax, FABRIC_STATUS_ERR_INVALID

ncd_fail_status:
    mov     dword ptr [rdi + NUDC_OFF_STATUS], eax
    mov     dword ptr [rdi + NUDC_OFF_BACKEND_ID], NU_BACKEND_UNAVAILABLE
    jmp     ncd_done

ncd_inv_no_comp:
    mov     eax, FABRIC_STATUS_ERR_INVALID

ncd_done:
    add     rsp, 30h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
NuCombinerDispatch ENDP

END
