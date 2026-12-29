; ==============================================================================
; gcf_belief.asm — GCF Belief Revision (DS011)
; Pure x64 MASM | Zero-CRT | Kernel32 Only
; Integrates with: genesis_g19.inc, genesis_gcf.inc
; ==============================================================================

INCLUDE genesis_gcf.inc

OPTION CASEMAP:NONE

PUBLIC GCF_ReviseBelief
PUBLIC GCF_BeliefUpdate

EXTERNDEF PrintA:PROC

.CONST
GCF_BELIEF_ALPHA   EQU 4000h   ; 0.25 — belief update learning rate

szBeliefOk   BYTE "[GCF] Belief revised",13,10,0
szNewline    BYTE 13,10,0

.CODE

; ------------------------------------------------------------------------------
; GCF_ReviseBelief(RCX = pState, RDX = concept_id, R8D = new_evidence_flags) -> RAX = updated_confidence / err
; Revises belief confidence for a concept based on new evidence
; ==============================================================================
GCF_ReviseBelief PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    sub     rsp, 40
    .ALLOCSTACK 40
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pState

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args

    ; Get source table to find concept's confidence
    mov     rsi, QWORD PTR [rbx + 10h] ; pSrcTable
    test    rsi, rsi
    jz      @@fail_state

    mov     rdi, rsi
    mov     r8, rdx                  ; r8 = concept_id
    imul    r8, r8, 80               ; r8 = concept_id * 80
    add     rdi, r8                  ; rdi = &pSrcTable[concept_id]

    ; Current confidence stored at offset 72 (curiosity_score reused)
    mov     eax, DWORD PTR [rdi + 72] ; current confidence_q16

    ; new_evidence_flags at R8D
    mov     ecx, r8d                  ; new_evidence_flags

    ; Belief update: new_conf = old_conf + ALPHA * (evidence - old_conf)
    ; evidence = new_evidence_flags mapped to Q16 confidence
    mov     edx, ecx
    shr     edx, 1                    ; scale evidence flags to Q16 range
    imul    edx, GCF_BELIEF_ALPHA     ; ALPHA * evidence
    shr     edx, 16

    mov     ecx, eax                  ; old_conf
    sub     ecx, edx                  ; old_conf - alpha*evidence (wrong direction)
    ; Correct: new = old + ALPHA * (evidence - old)
    mov     ecx, eax                  ; old_conf
    sub     ecx, edx                  ; old - alpha*evidence
    mov     ecx, eax                  ; restore old
    add     ecx, edx                  ; old + alpha*(evidence - old) = old + alpha*evidence - alpha*old
    ; Simplified: new = old + ALPHA * (evidence_Q16 - old)
    ; evidence_Q16 = new_evidence_flags << 1 (scale up)
    mov     ecx, r8d
    shl     ecx, 1                    ; evidence_Q16
    sub     ecx, eax                  ; evidence - old
    imul    ecx, GCF_BELIEF_ALPHA     ; ALPHA * (evidence - old)
    shr     ecx, 16
    add     eax, ecx                  ; new_conf = old + delta

    ; Clamp to [0, CONF_FULL]
    test    eax, eax
    jns     @@not_neg_belief
    xor     eax, eax
@@not_neg_belief:
    cmp     eax, CONF_FULL
    jbe     @@not_over_belief
    mov     eax, CONF_FULL
@@not_over_belief:

    ; Store back
    mov     DWORD PTR [rdi + 72], eax

    jmp     @@done_belief

@@fail_args:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done_belief

@@fail_state:
    mov     eax, GCF_ERR_STATE
    jmp     @@done_belief

@@done_belief:
    add     rsp, 40
    pop     rsi
    pop     rbx
    ret
GCF_ReviseBelief ENDP

; ------------------------------------------------------------------------------
; GCF_BeliefUpdate(RCX = pState, RDX = hypothesis_id, R8D = check_result) -> RAX = new_epistemic_state / err
; Updates epistemic state of a hypothesis based on check result
; ==============================================================================
GCF_BeliefUpdate PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 40
    .ALLOCSTACK 40
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pState

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args_b

    cmp     edx, GCF_CAP_HYPOTHESES
    jae     @@fail_args_b

    mov     rsi, QWORD PTR [rbx + 28h] ; pHypothesisTable
    test    rsi, rsi
    jz      @@fail_state_b

    ; Read current epistemic_state (offset 16)
    mov     r8, rdx
    imul    r8, 64                     ; hypothesis_id * sizeof(GCF_HYPOTHESIS_REC)
    mov     eax, DWORD PTR [rsi + r8 + 16] ; epistemic_state

    ; check_result at R8D: CHECK_PASS=1, CHECK_FAIL=2, CHECK_INCONCLUSIVE=3
    mov     ecx, r8d

    ; State transition:
    ; EPI_UNKNOWN(0) + PASS -> EPI_HYPOTHESIS(1)
    ; EPI_HYPOTHESIS(1) + PASS -> EPI_SUPPORTED(2)
    ; EPI_SUPPORTED(2) + PASS -> EPI_VERIFIED(3)
    ; Any + FAIL -> EPI_REFUTED(4)
    ; Any + INCONCLUSIVE -> EPI_CONFLICTED(5)

    cmp     ecx, CHECK_FAIL
    je      @@set_refuted

    cmp     ecx, CHECK_INCONCLUSIVE
    je      @@set_conflicted

    ; PASS case — advance state
    cmp     eax, EPI_UNKNOWN
    je      @@set_hypothesis
    cmp     eax, EPI_HYPOTHESIS
    je      @@set_supported
    cmp     eax, EPI_SUPPORTED
    je      @@set_verified
    ; Already verified or higher — stay
    jmp     @@done_belief_b

@@set_refuted:
    mov     eax, EPI_REFUTED
    jmp @@store_state

@@set_conflicted:
    mov     eax, EPI_CONFLICTED
    jmp @@store_state

@@set_hypothesis:
    mov     eax, EPI_HYPOTHESIS
    jmp @@store_state

@@set_supported:
    mov     eax, EPI_SUPPORTED
    jmp @@store_state

@@set_verified:
    mov     eax, EPI_VERIFIED
    jmp @@store_state

@@store_state:
    mov     DWORD PTR [rsi + r8 + 16], eax ; store new epistemic_state

@@done_belief_b:
    add     rsp, 40
    pop     rbx
    ret

@@fail_args_b:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done_belief_b

@@fail_state_b:
    mov     eax, GCF_ERR_STATE
    jmp     @@done_belief_b
GCF_BeliefUpdate ENDP

END
