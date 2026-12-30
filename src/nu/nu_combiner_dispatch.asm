; ============================================================================
; nu_combiner_dispatch.asm -- NU Combiner V1 Dispatcher on FabricSpace
;
; NuCombinerDispatch(req, completion)
; Reads the range in 64 KiB chunks through FabricSpaceRead and hashes each
; chunk into SHA-256. Also holds the streaming SHA-256 helpers.
; ============================================================================
OPTION CASEMAP:NONE
INCLUDE nu_combiner_contract.inc
includelib bcrypt.lib

EXTERN BCryptOpenAlgorithmProvider:PROC
EXTERN BCryptCloseAlgorithmProvider:PROC
EXTERN BCryptCreateHash:PROC
EXTERN BCryptDuplicateHash:PROC
EXTERN BCryptHashData:PROC
EXTERN BCryptFinishHash:PROC
EXTERN BCryptDestroyHash:PROC
EXTERN FabricSpaceRead:PROC
EXTERN NuCombinerRoute:PROC

PUBLIC NuCombinerDispatch
PUBLIC NuDispatchCore
PUBLIC NuShaInit
PUBLIC NuShaShutdown
PUBLIC NuShaBegin
PUBLIC NuShaDup
PUBLIC NuShaUpdate
PUBLIC NuShaFinish
PUBLIC NuShaAbort

.data
ALIGN 8
g_alg QWORD 0
g_sha256 WORD 'S','H','A','2','5','6',0

.data?
ALIGN 16
g_chunk BYTE NU_CHUNK_BYTES DUP(?)

.code

; SHA helpers return EAX 1 on success, 0 on failure.
NuShaInit PROC FRAME
    NU_ENTER
    lea rcx, g_alg
    lea rdx, g_sha256
    xor r8d, r8d
    xor r9d, r9d
    call BCryptOpenAlgorithmProvider
    test eax, eax
    setz al
    movzx eax, al
    NU_LEAVE
NuShaInit ENDP

NuShaShutdown PROC FRAME
    NU_ENTER
    mov rcx, qword ptr g_alg
    test rcx, rcx
    jz ss_out
    xor edx, edx
    call BCryptCloseAlgorithmProvider
    mov qword ptr g_alg, 0
ss_out:
    NU_LEAVE
NuShaShutdown ENDP

NuShaBegin PROC FRAME
    NU_ENTER
    mov qword ptr [rcx], 0
    mov rdx, rcx
    mov rcx, qword ptr g_alg
    test rcx, rcx
    jz sb_no
    xor r8d, r8d
    xor r9d, r9d
    mov qword ptr [rsp+20h], 0
    mov qword ptr [rsp+28h], 0
    mov qword ptr [rsp+30h], 0
    call BCryptCreateHash
    test eax, eax
    setz al
    movzx eax, al
    NU_LEAVE
sb_no:
    xor eax, eax
    NU_LEAVE
NuShaBegin ENDP

NuShaDup PROC FRAME
    NU_ENTER
    mov qword ptr [rdx], 0
    xor r8d, r8d
    xor r9d, r9d
    mov qword ptr [rsp+20h], 0
    call BCryptDuplicateHash
    test eax, eax
    setz al
    movzx eax, al
    NU_LEAVE
NuShaDup ENDP

NuShaUpdate PROC FRAME
    NU_ENTER
    mov rbx, rcx
    mov rsi, rdx
    mov rdi, r8
su_loop:
    test rdi, rdi
    jz su_ok
    mov r12d, 40000000h
    cmp rdi, r12
    jae su_go
    mov r12, rdi
su_go:
    mov rcx, rbx
    mov rdx, rsi
    mov r8d, r12d
    xor r9d, r9d
    call BCryptHashData
    test eax, eax
    jnz su_no
    add rsi, r12
    sub rdi, r12
    jmp su_loop
su_ok:
    mov eax, 1
    NU_LEAVE
su_no:
    xor eax, eax
    NU_LEAVE
NuShaUpdate ENDP

NuShaFinish PROC FRAME
    NU_ENTER
    mov rbx, rcx
    mov r8d, 32
    xor r9d, r9d
    call BCryptFinishHash
    test eax, eax
    setz sil
    movzx esi, sil
    mov rcx, rbx
    call BCryptDestroyHash
    mov eax, esi
    NU_LEAVE
NuShaFinish ENDP

NuShaAbort PROC FRAME
    NU_ENTER
    test rcx, rcx
    jz sa_out
    call BCryptDestroyHash
sa_out:
    NU_LEAVE
NuShaAbort ENDP

NuCombinerDispatch PROC
    xor r8d, r8d
    jmp NuDispatchCore
NuCombinerDispatch ENDP

; NuDispatchCore(req, completion, optional extra SHA-256 handle)
NuDispatchCore PROC FRAME
    NU_ENTER
    mov rsi, rcx
    mov rdi, rdx
    mov rbp, r8
    test rdi, rdi
    jz dc_null
    NU_ZERO64 rdi
    test rsi, rsi
    jz dc_inv
    mov rax, qword ptr [rsi+NUDR_OFF_REQ_ID]
    mov qword ptr [rdi+NUDC_OFF_REQ_ID], rax
    cmp qword ptr [rsi+NUDR_OFF_FLAGS], 0
    jne dc_inv

    mov rbx, qword ptr [rsi+NUDR_OFF_ROUTE_PTR]
    test rbx, rbx
    jz dc_route
    mov eax, dword ptr [rbx+NURT_OFF_STATUS]
    test eax, eax
    jnz dc_fail
    cmp dword ptr [rbx+NURT_OFF_BACKEND_ID], NU_BACKEND_CPU_FABRIC
    jne dc_ni
    mov rax, qword ptr [rbx+NURT_OFF_LOGICAL_START]
    cmp rax, qword ptr [rsi+NUDR_OFF_LOGICAL_START]
    jne dc_inv
    mov rax, qword ptr [rbx+NURT_OFF_LENGTH]
    cmp rax, qword ptr [rsi+NUDR_OFF_LENGTH]
    jne dc_inv
dc_route:
    mov rcx, qword ptr [rsi+NUDR_OFF_LOGICAL_START]
    mov rdx, qword ptr [rsi+NUDR_OFF_LENGTH]
    mov r8d, NU_BACKEND_CPU_FABRIC
    xor r9d, r9d
    lea rax, [rsp+50h]
    mov qword ptr [rsp+20h], rax
    call NuCombinerRoute
    test eax, eax
    jnz dc_fail

    lea rcx, [rsp+40h]
    call NuShaBegin
    test eax, eax
    jz dc_oom

    xor r12d, r12d                  ; done
    xor r13d, r13d                  ; chunks
dc_loop:
    mov r14, qword ptr [rsi+NUDR_OFF_LENGTH]
    sub r14, r12
    jz dc_finish
    cmp r14, NU_CHUNK_BYTES
    jbe dc_buf
    mov r14d, NU_CHUNK_BYTES
dc_buf:
    mov r15, qword ptr [rsi+NUDR_OFF_DST_BUF]
    test r15, r15
    jz dc_scratch
    add r15, r12
    jmp dc_read
dc_scratch:
    lea r15, g_chunk
dc_read:
    mov rcx, qword ptr [rsi+NUDR_OFF_LOGICAL_START]
    add rcx, r12
    mov rdx, r15
    mov r8, r14
    call FabricSpaceRead
    test eax, eax
    jz dc_io
    mov rcx, qword ptr [rsp+40h]
    mov rdx, r15
    mov r8, r14
    call NuShaUpdate
    test eax, eax
    jz dc_io
    test rbp, rbp
    jz dc_next
    mov rcx, rbp
    mov rdx, r15
    mov r8, r14
    call NuShaUpdate
    test eax, eax
    jz dc_io
dc_next:
    add r12, r14
    inc r13
    jmp dc_loop
dc_finish:
    mov rcx, qword ptr [rsp+40h]
    lea rdx, [rdi+NUDC_OFF_DIGEST32]
    call NuShaFinish
    test eax, eax
    jz dc_io2
    mov dword ptr [rdi+NUDC_OFF_BACKEND_ID], NU_BACKEND_CPU_FABRIC
    mov qword ptr [rdi+NUDC_OFF_BYTES_READ], r12
    mov qword ptr [rdi+NUDC_OFF_CHUNKS_DONE], r13
    xor eax, eax
    NU_LEAVE
dc_io:
    mov rcx, qword ptr [rsp+40h]
    call NuShaAbort
dc_io2:
    xor eax, eax
    mov qword ptr [rdi+NUDC_OFF_DIGEST32], rax
    mov qword ptr [rdi+NUDC_OFF_DIGEST32+8], rax
    mov qword ptr [rdi+NUDC_OFF_DIGEST32+16], rax
    mov qword ptr [rdi+NUDC_OFF_DIGEST32+24], rax
    mov eax, NU_STATUS_IO
    jmp dc_fail
dc_oom:
    mov eax, NU_STATUS_OOM
    jmp dc_fail
dc_ni:
    mov eax, NU_STATUS_NOT_IMPLEMENTED
    jmp dc_fail
dc_inv:
    mov eax, NU_STATUS_INVALID
dc_fail:
    mov dword ptr [rdi+NUDC_OFF_STATUS], eax
    NU_LEAVE
dc_null:
    mov eax, NU_STATUS_INVALID
    NU_LEAVE
NuDispatchCore ENDP

END
