; ============================================================================
; nu_combiner_aggregate.asm -- NU Combiner V1 Aggregator
;
; NuCombinerAggregateBegin(ctx)
; NuCombinerAggregateAdd(ctx, completion, payload)
; NuCombinerAggregateDispatch(ctx, req, completion)
; NuCombinerAggregateFinish(ctx, receipt)
;
; Records are aggregated in call order. Failed requests are counted and never
; contribute to the digest.
; ============================================================================
OPTION CASEMAP:NONE
INCLUDE nu_combiner_contract.inc

EXTERN NuShaBegin:PROC
EXTERN NuShaDup:PROC
EXTERN NuShaUpdate:PROC
EXTERN NuShaFinish:PROC
EXTERN NuShaAbort:PROC
EXTERN NuDispatchCore:PROC
EXTERN FabricSHA256:PROC

PUBLIC NuCombinerAggregateBegin
PUBLIC NuCombinerAggregateAdd
PUBLIC NuCombinerAggregateDispatch
PUBLIC NuCombinerAggregateFinish

.code

NuCombinerAggregateBegin PROC FRAME
    NU_ENTER
    mov rbx, rcx
    test rbx, rbx
    jz ab_inv
    NU_ZERO64 rbx
    lea rcx, [rbx+NUAG_OFF_HHASH]
    call NuShaBegin
    test eax, eax
    jz ab_oom
    xor eax, eax
    NU_LEAVE
ab_oom:
    mov dword ptr [rbx+NUAG_OFF_FINALIZED], 1
    mov eax, NU_STATUS_OOM
    NU_LEAVE
ab_inv:
    mov eax, NU_STATUS_INVALID
    NU_LEAVE
NuCombinerAggregateBegin ENDP

; AggOpen(ctx) -> EAX 1 if the context can accept another record
AggOpen PROC PRIVATE
    xor eax, eax
    test rcx, rcx
    jz ao_out
    cmp dword ptr [rcx+NUAG_OFF_FINALIZED], 0
    jne ao_out
    cmp qword ptr [rcx+NUAG_OFF_HHASH], 0
    je ao_out
    mov edx, 0FFFFFFFFh
    cmp qword ptr [rcx+NUAG_OFF_TOTAL_REQS], rdx
    jae ao_out
    mov eax, 1
ao_out:
    ret
AggOpen ENDP

; AggCount(ctx, completion, status)
AggCount PROC PRIVATE
    inc qword ptr [rcx+NUAG_OFF_TOTAL_REQS]
    test r8d, r8d
    jnz ac_fail
    inc qword ptr [rcx+NUAG_OFF_OK_REQS]
    mov rax, qword ptr [rdx+NUDC_OFF_BYTES_READ]
    add qword ptr [rcx+NUAG_OFF_TOTAL_BYTES], rax
    ret
ac_fail:
    inc qword ptr [rcx+NUAG_OFF_FAIL_REQS]
    cmp dword ptr [rcx+NUAG_OFF_FIRST_ERR], 0
    jne ac_out
    mov dword ptr [rcx+NUAG_OFF_FIRST_ERR], r8d
ac_out:
    ret
AggCount ENDP

NuCombinerAggregateAdd PROC FRAME
    NU_ENTER
    mov rbx, rcx
    mov rsi, rdx
    mov rdi, r8
    test rsi, rsi
    jz aa_inv
    call AggOpen
    test eax, eax
    jz aa_inv
    mov r12d, dword ptr [rsi+NUDC_OFF_STATUS]
    test r12d, r12d
    jnz aa_count
    mov r13, qword ptr [rsi+NUDC_OFF_BYTES_READ]
    test r13, r13
    jz aa_inv
    test rdi, rdi
    jz aa_inv
    mov r12d, NU_STATUS_CORRUPT
    cmp dword ptr [rsi+NUDC_OFF_BACKEND_ID], NU_BACKEND_CPU_FABRIC
    jne aa_count
    mov rax, r13
    add rax, NU_CHUNK_BYTES - 1
    jc aa_count
    shr rax, 16
    cmp rax, qword ptr [rsi+NUDC_OFF_CHUNKS_DONE]
    jne aa_count
    ; The payload must be the bytes the dispatcher read.
    mov rcx, rdi
    mov rdx, r13
    lea r8, [rsp+40h]
    call FabricSHA256
    test eax, eax
    jz aa_count
    xor ecx, ecx
aa_cmp:
    mov rax, qword ptr [rsp+40h+rcx*8]
    cmp rax, qword ptr [rsi+NUDC_OFF_DIGEST32+rcx*8]
    jne aa_count
    inc ecx
    cmp ecx, 4
    jb aa_cmp
    mov rcx, qword ptr [rbx+NUAG_OFF_HHASH]
    lea rdx, [rsp+60h]
    call NuShaDup
    mov r12d, NU_STATUS_OOM
    test eax, eax
    jz aa_count
    mov rcx, qword ptr [rsp+60h]
    mov rdx, rdi
    mov r8, r13
    call NuShaUpdate
    test eax, eax
    jz aa_io
    mov rcx, qword ptr [rbx+NUAG_OFF_HHASH]
    call NuShaAbort
    mov rax, qword ptr [rsp+60h]
    mov qword ptr [rbx+NUAG_OFF_HHASH], rax
    xor r12d, r12d
    jmp aa_count
aa_io:
    mov rcx, qword ptr [rsp+60h]
    call NuShaAbort
    mov r12d, NU_STATUS_IO
aa_count:
    mov rcx, rbx
    mov rdx, rsi
    mov r8d, r12d
    call AggCount
    xor eax, eax
    NU_LEAVE
aa_inv:
    mov eax, NU_STATUS_INVALID
    NU_LEAVE
NuCombinerAggregateAdd ENDP

; Dispatches a request and appends it to the aggregate in one pass.
; Returns the dispatch status.
NuCombinerAggregateDispatch PROC FRAME
    NU_ENTER
    mov rbx, rcx
    mov rsi, rdx
    mov rdi, r8
    test rsi, rsi
    jz ad_inv
    test rdi, rdi
    jz ad_inv
    call AggOpen
    test eax, eax
    jz ad_inv
    mov rcx, qword ptr [rbx+NUAG_OFF_HHASH]
    lea rdx, [rsp+40h]
    call NuShaDup
    test eax, eax
    jz ad_oom
    mov rcx, rsi
    mov rdx, rdi
    mov r8, qword ptr [rsp+40h]
    call NuDispatchCore
    mov r12d, eax
    test r12d, r12d
    jnz ad_drop
    mov rcx, qword ptr [rbx+NUAG_OFF_HHASH]
    call NuShaAbort
    mov rax, qword ptr [rsp+40h]
    mov qword ptr [rbx+NUAG_OFF_HHASH], rax
    jmp ad_count
ad_drop:
    mov rcx, qword ptr [rsp+40h]
    call NuShaAbort
ad_count:
    mov rcx, rbx
    mov rdx, rdi
    mov r8d, r12d
    call AggCount
    mov eax, r12d
    NU_LEAVE
ad_oom:
    mov eax, NU_STATUS_OOM
    NU_LEAVE
ad_inv:
    mov eax, NU_STATUS_INVALID
    NU_LEAVE
NuCombinerAggregateDispatch ENDP

NuCombinerAggregateFinish PROC FRAME
    NU_ENTER
    mov rbx, rcx
    mov rdi, rdx
    test rbx, rbx
    jz af_inv
    test rdi, rdi
    jz af_inv
    cmp dword ptr [rbx+NUAG_OFF_FINALIZED], 0
    jne af_inv
    cmp qword ptr [rbx+NUAG_OFF_HHASH], 0
    je af_inv
    mov dword ptr [rbx+NUAG_OFF_FINALIZED], 1
    NU_ZERO64 rdi
    mov rcx, qword ptr [rbx+NUAG_OFF_HHASH]
    mov qword ptr [rbx+NUAG_OFF_HHASH], 0
    lea rdx, [rdi+NURC_OFF_DIGEST32]
    call NuShaFinish
    mov esi, eax
    mov dword ptr [rdi+NURC_OFF_CONTRACT_VER], NU_COMBINER_CONTRACT_VERSION
    mov eax, dword ptr [rbx+NUAG_OFF_TOTAL_REQS]
    mov dword ptr [rdi+NURC_OFF_TOTAL_REQS], eax
    mov eax, dword ptr [rbx+NUAG_OFF_OK_REQS]
    mov dword ptr [rdi+NURC_OFF_OK_REQS], eax
    mov eax, dword ptr [rbx+NUAG_OFF_FAIL_REQS]
    mov dword ptr [rdi+NURC_OFF_FAIL_REQS], eax
    mov rax, qword ptr [rbx+NUAG_OFF_TOTAL_BYTES]
    mov qword ptr [rdi+NURC_OFF_TOTAL_BYTES], rax
    mov eax, NU_STATUS_IO
    test esi, esi
    jz af_set
    cmp qword ptr [rbx+NUAG_OFF_FAIL_REQS], 0
    je af_empty
    mov eax, dword ptr [rbx+NUAG_OFF_FIRST_ERR]
    jmp af_set
af_empty:
    mov eax, NU_STATUS_INVALID
    cmp qword ptr [rbx+NUAG_OFF_OK_REQS], 0
    je af_set
    xor eax, eax
af_set:
    mov dword ptr [rdi+NURC_OFF_STATUS], eax
    NU_LEAVE
af_inv:
    mov eax, NU_STATUS_INVALID
    NU_LEAVE
NuCombinerAggregateFinish ENDP

END
