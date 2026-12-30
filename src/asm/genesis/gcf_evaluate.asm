; gcf_evaluate.asm - DS019/DS020 evaluation
; Pure x64 MASM | Zero-CRT | Kernel32 only

INCLUDE genesis_gcf.inc
OPTION CASEMAP:NONE

EXTERNDEF GCF_NextWord:PROC
EXTERNDEF GenesisDictLookup:PROC

.CODE

; GCF_EvaluateCapability(pState, text, len) -> fraction of known words (q16)
GCF_ENTER GCF_EvaluateCapability
GCF_CORE GCF_EvaluateCapability, r13
    test    rsi, rsi
    jz      GCF_EvaluateCapability_fail
    test    edi, edi
    jz      GCF_EvaluateCapability_fail
    xor     r12d, r12d
    xor     r14d, r14d
    xor     r15d, r15d
ev_loop:
    mov     rcx, rsi
    mov     edx, edi
    mov     r8d, r12d
    call    GCF_NextWord
    cmp     eax, edx
    je      ev_end
    mov     r12d, edx
    mov     r8d, edx
    sub     r8d, eax
    lea     rdx, [rsi + rax]
    mov     rcx, r13
    call    GenesisDictLookup
    inc     r14d
    cmp     rax, -1
    je      ev_loop
    inc     r15d
    jmp     ev_loop
ev_end:
    xor     eax, eax
    test    r14d, r14d
    jz      GCF_EvaluateCapability_done
    imul    eax, r15d, GCF_Q_FULL
    xor     edx, edx
    div     r14d
GCF_LEAVE GCF_EvaluateCapability

; GCF_MeasureImprovement(pState) -> concepts gained since the previous measurement
GCF_ENTER GCF_MeasureImprovement
mov     eax, [rbx].GCF_STATE.novelty_count
    mov     ecx, DWORD PTR [rbx].GCF_STATE.reserved
    mov     DWORD PTR [rbx].GCF_STATE.reserved, eax
    sub     eax, ecx
    jae     GCF_MeasureImprovement_done
    xor     eax, eax
GCF_LEAVE GCF_MeasureImprovement

END
