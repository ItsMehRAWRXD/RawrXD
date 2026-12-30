; gcf_belief.asm - DS011 belief revision
; Pure x64 MASM | Zero-CRT | Kernel32 only

INCLUDE genesis_gcf.inc
OPTION CASEMAP:NONE


.CODE

; GCF_ReviseBelief(pState, concept_id, evidence_flags) -> updated confidence
GCF_ENTER GCF_ReviseBelief
test    edi, edi
    jz      GCF_ReviseBelief_fail
    mov     r13, [rbx].GCF_STATE.pHypothesisTable
    mov     ecx, [rbx].GCF_STATE.hypothesis_count
    mov     eax, GCF_FAIL
rb_loop:
    test    ecx, ecx
    jz      GCF_ReviseBelief_done
    cmp     [r13].GCF_HYPOTHESIS_REC.subject_id, esi
    jne     rb_next
    or      [r13].GCF_HYPOTHESIS_REC.evidence_flags, edi
    mov     eax, [r13].GCF_HYPOTHESIS_REC.confidence_q16
    add     eax, 2000h
    cmp     eax, GCF_Q_FULL
    jbe     rb_store
    mov     eax, GCF_Q_FULL
rb_store:
    mov     [r13].GCF_HYPOTHESIS_REC.confidence_q16, eax
rb_next:
    add     r13, SIZEOF GCF_HYPOTHESIS_REC
    dec     ecx
    jmp     rb_loop
GCF_LEAVE GCF_ReviseBelief

; GCF_BeliefUpdate(pState, hypothesis_id, passed) -> epistemic state
GCF_ENTER GCF_BeliefUpdate
GCF_REC GCF_BeliefUpdate, r13, esi, pHypothesisTable, hypothesis_count, GCF_HYPOTHESIS_REC
    mov     eax, EPI_REFUTED
    test    edi, edi
    jz      bu_store
    mov     eax, EPI_SUPPORTED
bu_store:
    mov     [r13].GCF_HYPOTHESIS_REC.epistemic_state, eax
GCF_LEAVE GCF_BeliefUpdate

END
