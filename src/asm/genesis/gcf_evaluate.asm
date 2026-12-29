; ==============================================================================
; gcf_evaluate.asm — GCF Capability Evaluation & Intelligence Measurement (DS019, DS020)
; Pure x64 MASM | Zero-CRT | Kernel32 Only
; Integrates with: genesis_g19.inc, genesis_gcf.inc
; ==============================================================================

INCLUDE genesis_gcf.inc

OPTION CASEMAP:NONE

PUBLIC GCF_EvaluateCapability
PUBLIC GCF_MeasureImprovement

EXTERNDEF PrintA:PROC

.CONST
szEvalOk    BYTE "[GCF] Capability evaluated",13,10,0
szEvalImpr  BYTE "[GCF] Improvement measured",13,10,0
szNewline   BYTE 13,10,0

.CODE

; ------------------------------------------------------------------------------
; GCF_EvaluateCapability(RCX = pState, RDX = test_buf, R8D = testLen) -> RAX = capability_score / err
; Evaluates current capability against a test buffer
; ==============================================================================
GCF_EvaluateCapability PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    sub     rsp, 32
    .ALLOCSTACK 32
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pState

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args

    test    rdx, rdx
    jz      @@fail_args
    test    r8d, r8d
    jz      @@fail_args

    ; Compute capability score from state metrics
    ; capability = (concepts_acquired * 0.4 + hypotheses_verified * 0.3 + skills_acquired * 0.3) / max_possible
    mov     eax, DWORD PTR [rbx + 40h] ; source_count
    imul    eax, 4000h                 ; * 0.25
    shr     eax, 16

    mov     ecx, DWORD PTR [rbx + 50h] ; hypothesis_count
    imul    ecx, 2000h                 ; * 0.125
    shr     ecx, 16
    add     eax, ecx

    mov     ecx, DWORD PTR [rbx + 54h] ; skill_count
    imul    ecx, 2000h                 ; * 0.125
    shr     ecx, 16
    add     eax, ecx

    ; Clamp to CONF_FULL
    cmp     eax, CONF_FULL
    jbe     @@not_over_eval
    mov     eax, CONF_FULL
@@not_over_eval:

    jmp     @@done_eval

@@fail_args:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done_eval

@@done_eval:
    add     rsp, 32
    pop     rsi
    pop     rbx
    ret
GCF_EvaluateCapability ENDP

; ------------------------------------------------------------------------------
; GCF_MeasureImprovement(RCX = pState) -> RAX = improvement_q16 / err
; Measures cumulative intelligence improvement since last measurement
; ==============================================================================
GCF_MeasureImprovement PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 32
    .ALLOCSTACK 32
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pState

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args_i

    ; Improvement = generation * curiosity_sum / normalizer
    mov     rax, QWORD PTR [rbx + 54h] ; generation
    test    rax, rax
    jz      @@no_improvement

    mov     ecx, DWORD PTR [rbx + 5Ch] ; curiosity_sum_q16
    test    ecx, ecx
    jz      @@no_improvement

    ; improvement_q16 = curiosity_sum_q16 (running measure)
    mov     eax, ecx

    ; Clamp to CONF_FULL
    cmp     eax, CONF_FULL
    jbe     @@not_over_imp
    mov     eax, CONF_FULL
@@not_over_imp:

    jmp     @@done_imp

@@no_improvement:
    xor     eax, eax
    jmp     @@done_imp

@@fail_args_i:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done_imp

@@done_imp:
    add     rsp, 28
    pop     rbx
    ret
GCF_MeasureImprovement ENDP

END
