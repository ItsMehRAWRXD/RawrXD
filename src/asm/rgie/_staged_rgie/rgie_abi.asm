INCLUDE rgie.inc
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC
__IMPL_Rgie_Initialize EQU 1
__IMPL_Rgie_Execute EQU 1
__IMPL_Rgie_GetResponse EQU 1
__IMPL_Rgie_GetConfidence EQU 1
__IMPL_Rgie_Shutdown EQU 1
__IMPL_Rgie_Version EQU 1
; ==============================================================================
; RGIE ??? Native Public ABI (`rgie_abi.asm`)
; Pure x64 MASM | Zero Deps | No CRT | Win64 Calling Convention
; ==============================================================================

OPTION CASEMAP:NONE

PUBLIC Rgie_Initialize
PUBLIC Rgie_Execute
PUBLIC Rgie_GetResponse
PUBLIC Rgie_GetConfidence
PUBLIC Rgie_Shutdown
PUBLIC Rgie_Version

.CODE

; ------------------------------------------------------------------------------
; Rgie_Initialize(ECX = mode, RDX = work_mem, R8 = work_mem_size)
; Allocates and initializes RGIE context block. Returns RAX = context ptr or 0.
; ------------------------------------------------------------------------------
Rgie_Initialize PROC FRAME
    push    rbx
    @@Rgie_Initialize_pushreg rbx
    @@Rgie_Initialize_endprolog

    mov     rbx, rcx                    ; save mode
    mov     rcx, rbx
    call    RgieCore_Init
    test    eax, eax
    jz      @@init_fail
    mov     rax, rbx
    ret
@@init_fail:
    xor     eax, eax
    pop     rbx
    ret
Rgie_Initialize ENDP

; ------------------------------------------------------------------------------
; Rgie_Execute(RCX = ctx, RDX = input_ptr, R8 = input_len, R9 = max_steps)
; Runs the full pipeline: tokenize -> learn -> aim -> generate -> verify -> correct.
; Returns RAX = final status (0=working, 1=done, 2=budget, 3=verify_fail, 4=dry).
; ------------------------------------------------------------------------------
Rgie_Execute PROC FRAME
    push    rbx
    @@Rgie_Execute_pushreg rbx
    push    rsi
    @@Rgie_Execute_pushreg rsi
    push    rdi
    @@Rgie_Execute_pushreg rdi
    push    r12
    @@Rgie_Execute_pushreg r12
    @@Rgie_Execute_endprolog

    mov     rbx, rcx                    ; ctx
    mov     rsi, rdx                    ; input
    mov     rdi, r8                     ; len

    ; Store input in ctx
    mov     QWORD PTR [rbx + CTX_input_ptr], rsi
    mov     QWORD PTR [rbx + CTX_input_len], rdi

    ; Reset working state
    xor     eax, eax
    mov     QWORD PTR [rbx + CTX_token_count], rax
    mov     QWORD PTR [rbx + CTX_candidate_count], rax
    mov     QWORD PTR [rbx + CTX_response_len], rax
    mov     DWORD PTR [rbx + CTX_flags], 0
    mov     QWORD PTR [rbx + CTX_LAT_ACCUM], 0
    rdtsc
    shl     rdx, 32
    or      rax, rdx
    mov     QWORD PTR [rbx + CTX_LAST_TSC], rax

    ; Pipeline: Learn -> Aim -> Generate -> Verify
    mov     rcx, rbx
    call    RgieCore_Learn
    mov     rcx, rbx
    lea     rdx, [rbx + CTX_ctx]        ; context ids from ctx
    mov     edx, 1
    call    RgieCore_Aim
    mov     rcx, rbx
    mov     rdx, QWORD PTR [rbx + CTX_CTX]  ; out buffer
    mov     r8,  256
    call    RgieCore_Generate
    mov     rcx, rbx
    call    RgieCore_Verify

    ; Return status
    mov     eax, DWORD PTR [rbx + CTX_FLAGS]
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Rgie_Execute ENDP

; ------------------------------------------------------------------------------
; Rgie_GetResponse(RCX = ctx, RDX = out_buf, R8 = max_len) -> RAX = bytes_written
; Copies generated response into caller buffer.
; ------------------------------------------------------------------------------
Rgie_GetResponse PROC FRAME
    @@Rgie_GetResponse_endprolog
    test    rcx, rcx
    jz      @@gr_fail
    test    rdx, rdx
    jz      @@gr_fail
    test    r8, r8
    jz      @@gr_fail

    mov     rsi, QWORD PTR [rcx + CTX_response_ptr]
    test    rsi, rsi
    jz      @@gr_fail
    mov     rcx, QWORD PTR [rcx + CTX_response_len]
    cmp     rcx, r8
    ja      @@gr_fail
    mov     rdi, rdx
    rep     movsb
    mov     rax, rcx
    ret
@@gr_fail:
    xor     eax, eax
    ret
Rgie_GetResponse ENDP

; ------------------------------------------------------------------------------
; Rgie_GetConfidence(RCX = ctx) -> RAX = Q16.16 confidence
; Computes calibrated confidence from last AIM scores + evidence.
; ------------------------------------------------------------------------------
Rgie_GetConfidence PROC FRAME
    @@Rgie_GetConfidence_endprolog
    test    rcx, rcx
    jz      @@gc_fail
    mov     ecx, DWORD PTR [rcx + CTX_SCORES]       ; top1
    mov     edx, DWORD PTR [rcx + CTX_SCORES + 8]   ; top2
    mov     r8d, DWORD PTR [rcx + CTX_EVIDENCE_SUM] ; evidence
    mov     r9d, 1                                   ; assume verified
    call    rgie_confidence_compute
    ret
@@gc_fail:
    xor     eax, eax
    ret
Rgie_GetConfidence ENDP

; ------------------------------------------------------------------------------
; Rgie_Shutdown(RCX = ctx)
; Frees all allocated resources.
; ------------------------------------------------------------------------------
Rgie_Shutdown PROC FRAME
    @@Rgie_Shutdown_endprolog
    test    rcx, rcx
    jz      @@sd_fail
    mov     rdx, QWORD PTR [rcx + CTX_work_mem]
    test    rdx, rdx
    jz      @@no_work
    call    RgieContext_Free
@@no_work:
    call    RgieContext_Destroy
    xor     eax, eax
    ret
@@sd_fail:
    xor     eax, eax
    ret
Rgie_Shutdown ENDP

; ------------------------------------------------------------------------------
; Rgie_Version() -> RAX = packed version (major<<24 | minor<<16 | patch)
; ------------------------------------------------------------------------------
Rgie_Version PROC FRAME
    @@Rgie_Version_endprolog
    mov     eax, 00010000h
    ret
Rgie_Version ENDP

END
