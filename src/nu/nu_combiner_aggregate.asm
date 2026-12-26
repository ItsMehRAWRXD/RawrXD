; ============================================================================
; nu_combiner_aggregate.asm -- NU Combiner V1 Aggregator (NEW-DEFINED, x64 MASM)
; ============================================================================
; Ordered deterministic aggregation over NU_DISPATCH_COMPLETION records with
; explicit fail-closed partial-failure semantics and streaming CNG SHA-256
; receipt digest.
; Zero CRT / Qt / Python dependencies.
; ============================================================================
OPTION CASEMAP:NONE

INCLUDE ..\fabric\fabric_constants.inc
INCLUDE ..\fabric\fabric_layout.inc
INCLUDE nu_combiner_contract.inc

EXTERN FabricSha256Begin:PROC
EXTERN FabricSha256Update:PROC
EXTERN FabricSha256Finish:PROC
EXTERN FabricSha256Abort:PROC

PUBLIC NuCombinerAggregateBegin
PUBLIC NuCombinerAggregateAdd
PUBLIC NuCombinerAggregateFinish

.code

; ============================================================================
; int NuCombinerAggregateBegin(NU_AGGREGATE_CTX* ctx_64b)
; Returns FABRIC_STATUS_OK (0) or error.
; Entry RSP = 8 mod 16. 1 push (8B) + 20h (32B) = 40B -> RSP 0 mod 16.
; ============================================================================
NuCombinerAggregateBegin PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    test    rcx, rcx
    jz      nab_inv

    mov     rbx, rcx
    xor     eax, eax
    xor     ecx, ecx
nab_z:
    mov     qword ptr [rbx + rcx*8], rax
    inc     ecx
    cmp     ecx, 8
    jb      nab_z

    lea     rcx, [rbx + NUAG_OFF_HHASH]
    call    FabricSha256Begin
    test    eax, eax
    jz      nab_oom

    xor     eax, eax
    jmp     nab_done

nab_oom:
    mov     eax, FABRIC_STATUS_ERR_OOM
    jmp     nab_done

nab_inv:
    mov     eax, FABRIC_STATUS_ERR_INVALID

nab_done:
    add     rsp, 20h
    pop     rbx
    ret
NuCombinerAggregateBegin ENDP

; ============================================================================
; int NuCombinerAggregateAdd(NU_AGGREGATE_CTX* ctx_64b,
;                            const NU_DISPATCH_COMPLETION* comp_64b,
;                            const void* payload_buf)
; Ordered deterministic aggregation:
;   - If comp.status != FABRIC_STATUS_OK: records failure & first_error,
;     does NOT feed invalid bytes into streaming SHA-256.
;   - If comp.status == FABRIC_STATUS_OK: feeds payload_buf[0..bytes_read]
;     into streaming SHA-256 and updates totals.
; Returns FABRIC_STATUS_OK (0) if ctx accepted the record, or ERR_INVALID.
; Entry RSP = 8 mod 16. 3 pushes (24B) + 20h (32B) = 56B -> RSP 0 mod 16.
; ============================================================================
NuCombinerAggregateAdd PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    test    rcx, rcx
    jz      naa_inv
    test    rdx, rdx
    jz      naa_inv

    mov     rbx, rcx                        ; ctx
    mov     rsi, rdx                        ; comp
    mov     rdi, r8                         ; payload_buf

    cmp     dword ptr [rbx + NUAG_OFF_FINALIZED], 0
    jne     naa_inv

    inc     qword ptr [rbx + NUAG_OFF_TOTAL_REQS]

    mov     eax, dword ptr [rsi + NUDC_OFF_STATUS]
    cmp     eax, FABRIC_STATUS_OK
    jne     naa_rec_fail

    ; Succeeded completion: require non-null payload_buf if bytes_read > 0
    mov     r8, qword ptr [rsi + NUDC_OFF_BYTES_READ]
    test    r8, r8
    jz      naa_ok_cnt
    test    rdi, rdi
    jz      naa_inv

    mov     rcx, qword ptr [rbx + NUAG_OFF_HHASH]
    mov     rdx, rdi
    ; r8d = bytes_read
    call    FabricSha256Update
    test    eax, eax
    jz      naa_hash_err

    mov     rax, qword ptr [rsi + NUDC_OFF_BYTES_READ]
    add     qword ptr [rbx + NUAG_OFF_TOTAL_BYTES], rax

naa_ok_cnt:
    inc     qword ptr [rbx + NUAG_OFF_OK_REQS]
    xor     eax, eax
    jmp     naa_done

naa_hash_err:
    mov     eax, FABRIC_STATUS_ERR_IO
naa_rec_fail:
    inc     qword ptr [rbx + NUAG_OFF_FAIL_REQS]
    cmp     dword ptr [rbx + NUAG_OFF_FIRST_ERR], 0
    jne     naa_rec_done
    mov     dword ptr [rbx + NUAG_OFF_FIRST_ERR], eax
naa_rec_done:
    xor     eax, eax
    jmp     naa_done

naa_inv:
    mov     eax, FABRIC_STATUS_ERR_INVALID

naa_done:
    add     rsp, 20h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
NuCombinerAggregateAdd ENDP

; ============================================================================
; int NuCombinerAggregateFinish(NU_AGGREGATE_CTX* ctx_64b,
;                               NU_AGGREGATE_RECEIPT* receipt_64b)
; Finalizes streaming SHA-256 and writes deterministic NU_AGGREGATE_RECEIPT.
; Fail-closed partial-failure semantics:
;   receipt.status = FABRIC_STATUS_OK iff (fail_reqs == 0 && ok_reqs > 0),
;   else first_error (or ERR_INVALID if 0 requests).
; Returns receipt.status.
; Entry RSP = 8 mod 16. 3 pushes (24B) + 20h (32B) = 56B -> RSP 0 mod 16.
; ============================================================================
NuCombinerAggregateFinish PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    test    rcx, rcx
    jz      naf_inv
    test    rdx, rdx
    jz      naf_inv

    mov     rbx, rcx                        ; ctx
    mov     rdi, rdx                        ; receipt

    cmp     dword ptr [rbx + NUAG_OFF_FINALIZED], 0
    jne     naf_inv
    mov     dword ptr [rbx + NUAG_OFF_FINALIZED], 1

    ; Zero receipt
    xor     eax, eax
    xor     ecx, ecx
naf_z:
    mov     qword ptr [rdi + rcx*8], rax
    inc     ecx
    cmp     ecx, 8
    jb      naf_z

    ; Finalize CNG hash (always destroys hHash)
    mov     rcx, qword ptr [rbx + NUAG_OFF_HHASH]
    mov     qword ptr [rbx + NUAG_OFF_HHASH], 0
    test    rcx, rcx
    jz      naf_no_hash
    lea     rdx, [rdi + NURC_OFF_DIGEST32]
    call    FabricSha256Finish
naf_no_hash:

    mov     dword ptr [rdi + NURC_OFF_CONTRACT_VER], NU_COMBINER_CONTRACT_VERSION
    mov     eax, dword ptr [rbx + NUAG_OFF_TOTAL_REQS]
    mov     dword ptr [rdi + NURC_OFF_TOTAL_REQS], eax
    mov     eax, dword ptr [rbx + NUAG_OFF_OK_REQS]
    mov     dword ptr [rdi + NURC_OFF_OK_REQS], eax
    mov     eax, dword ptr [rbx + NUAG_OFF_FAIL_REQS]
    mov     dword ptr [rdi + NURC_OFF_FAIL_REQS], eax
    mov     rax, qword ptr [rbx + NUAG_OFF_TOTAL_BYTES]
    mov     qword ptr [rdi + NURC_OFF_TOTAL_BYTES], rax

    ; Fail-closed status
    cmp     qword ptr [rbx + NUAG_OFF_FAIL_REQS], 0
    jne     naf_partial_fail
    cmp     qword ptr [rbx + NUAG_OFF_OK_REQS], 0
    je      naf_empty
    mov     dword ptr [rdi + NURC_OFF_STATUS], FABRIC_STATUS_OK
    xor     eax, eax
    jmp     naf_done

naf_partial_fail:
    mov     eax, dword ptr [rbx + NUAG_OFF_FIRST_ERR]
    test    eax, eax
    jnz     naf_set_err
    mov     eax, FABRIC_STATUS_ERR_IO
naf_set_err:
    mov     dword ptr [rdi + NURC_OFF_STATUS], eax
    jmp     naf_done

naf_empty:
    mov     eax, FABRIC_STATUS_ERR_INVALID
    mov     dword ptr [rdi + NURC_OFF_STATUS], eax
    jmp     naf_done

naf_inv:
    mov     eax, FABRIC_STATUS_ERR_INVALID

naf_done:
    add     rsp, 20h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
NuCombinerAggregateFinish ENDP

END
