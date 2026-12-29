; ==============================================================================
; gcf_hypothesis.asm — GCF Hypothesis Generation & Verification (DS014, DS015)
; Pure x64 MASM | Zero-CRT | Kernel32 Only
; Integrates with: genesis_g19.inc, genesis_gcf.inc
; ==============================================================================

INCLUDE genesis_gcf.inc

OPTION CASEMAP:NONE

PUBLIC GCF_GenerateHypothesis
PUBLIC GCF_VerifyHypothesis

EXTERNDEF PrintA:PROC

.CONST
GCF_HYPOTHESIS_CONFIDENCE_INIT   EQU 4000h   ; 0.25 initial confidence
GCF_VERIFY_PASS_THRESHOLD        EQU 8000h   ; 0.5 — passes needed to verify

szHypOk    BYTE "[GCF] Hypothesis generated",13,10,0
szHypVerify  BYTE "[GCF] Hypothesis verified",13,10,0
szNewline    BYTE 13,10,0

.CODE

; ------------------------------------------------------------------------------
; GCF_GenerateHypothesis(RCX = pState, RDX = subject_id, R8D = predicate_id, R9D = object_id) -> RAX = hypothesis_id / err
; Generates a hypothesis (subject-predicate-object triple) with initial epistemic state
; ==============================================================================
GCF_GenerateHypothesis PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 32
    .ALLOCSTACK 32
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pState

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args

    mov     rsi, QWORD PTR [rbx + 28h] ; pHypothesisTable
    test    rsi, rsi
    jz      @@fail_state

    mov     eax, DWORD PTR [rbx + 50h] ; hypothesis_count
    cmp     eax, GCF_CAP_HYPOTHESES
    jae     @@fail_capacity

    ; hypothesis_id = current count
    mov     ecx, eax

    ; Write hypothesis record
    mov     rdi, rsi
    imul    rcx, rax, 64               ; hypothesis_id * sizeof(GCF_HYPOTHESIS_REC)
    add     rdi, rcx                   ; rdi = &pHypothesisTable[hypothesis_id]

    xor     rax, rax
    mov     rcx, 64 / 8
    rep     stosq                      ; zero the record

    mov     DWORD PTR [rdi], ecx               ; hypothesis_id
    mov     DWORD PTR [rdi + 4], edx           ; subject_id
    mov     DWORD PTR [rdi + 8], r8d           ; predicate_id
    mov     DWORD PTR [rdi + 12], r9d          ; object_id
    mov     DWORD PTR [rdi + 16], EPI_HYPOTHESIS ; epistemic_state
    mov     DWORD PTR [rdi + 20], EVID_INFERRED  ; evidence_flags
    mov     DWORD PTR [rdi + 24], GCF_HYPOTHESIS_CONFIDENCE_INIT ; confidence_q16
    mov     DWORD PTR [rdi + 28], 0              ; verification_passes
    mov     DWORD PTR [rdi + 32], 0              ; contradiction_id
    mov     DWORD PTR [rbx + 54h], 0             ; generation (will be set below)
    mov     DWORD PTR [rdi + 40], 0              ; estimated_cost
    mov     DWORD PTR [rdi + 44], 0              ; reasoning_flags
    mov     DWORD PTR [rdi + 48], 0              ; provenance_id
    mov     DWORD PTR [rdi + 52], 0              ; reserved
    mov     DWORD PTR [rdi + 56], 0              ; reserved
    mov     DWORD PTR [rdi + 60], 0              ; reserved

    ; Set generation counter
    mov     rax, QWORD PTR [rbx + 54h] ; generation
    inc     rax
    mov     QWORD PTR [rbx + 54h], rax
    mov     QWORD PTR [rdi + 40], rax  ; generation in hypothesis record

    ; Increment hypothesis count
    inc     DWORD PTR [rbx + 50h]

    mov     eax, ecx                 ; return hypothesis_id
    jmp     @@done_hyp

@@fail_args:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done_hyp

@@fail_state:
    mov     eax, GCF_ERR_STATE
    jmp     @@done_hyp

@@fail_capacity:
    mov     eax, GCF_ERR_CAPACITY
    jmp     @@done_hyp

@@done_hyp:
    add     rsp, 32
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GCF_GenerateHypothesis ENDP

; ------------------------------------------------------------------------------
; GCF_VerifyHypothesis(RCX = pState, RDX = hypothesis_id) -> RAX = verification_pass_count / err
; Verifies a hypothesis against available evidence
; ==============================================================================
GCF_VerifyHypothesis PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    sub     rsp, 32
    .ALLOCSTACK 32
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pState

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args_h

    cmp     edx, GCF_CAP_HYPOTHESES
    jae     @@fail_args_h

    mov     rsi, QWORD PTR [rbx + 28h] ; pHypothesisTable
    test    rsi, rsi
    jz      @@fail_state_h

    ; Read current verification_passes (offset 28)
    mov     r8, rdx
    shl     r8, 6                      ; r8 = hypothesis_id * 64
    mov     eax, DWORD PTR [rsi + r8 + 28] ; verification_passes

    ; Simple verification: if confidence_q16 >= threshold, increment passes
    mov     ecx, DWORD PTR [rsi + r8 + 24] ; confidence_q16
    cmp     ecx, GCF_VERIFY_PASS_THRESHOLD
    jb      @@below_threshold

    inc     eax                      ; increment verification_passes
    mov     DWORD PTR [rsi + r8 + 28], eax ; store back

    ; If enough passes, advance epistemic state to VERIFIED
    cmp     eax, 3                   ; 3 passes = verified
    jb      @@not_verified_yet

    mov     DWORD PTR [rsi + r8 + 16], EPI_VERIFIED ; epistemic_state

@@not_verified_yet:
    jmp     @@done_verify

@@below_threshold:
    ; Confidence too low — cannot verify
    mov     eax, 0
    jmp     @@done_verify

@@fail_args_h:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done_verify

@@fail_state_h:
    mov     eax, GCF_ERR_STATE
    jmp     @@done_verify

@@done_verify:
    add     rsp, 32
    pop     rsi
    pop     rbx
    ret
GCF_VerifyHypothesis ENDP

END
