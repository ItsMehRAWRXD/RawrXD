; gcf_contradiction.asm - DS009 contradiction detection
; Pure x64 MASM | Zero-CRT | Kernel32 only

INCLUDE genesis_gcf.inc
OPTION CASEMAP:NONE


.CODE

; GCF_DetectContradiction(pState, subject, object) -> number of conflicting hypotheses
GCF_ENTER GCF_DetectContradiction
mov     r13, [rbx].GCF_STATE.pHypothesisTable
    mov     ecx, [rbx].GCF_STATE.hypothesis_count
    xor     eax, eax
dc_loop:
    test    ecx, ecx
    jz      GCF_DetectContradiction_done
    cmp     [r13].GCF_HYPOTHESIS_REC.subject_id, esi
    jne     dc_next
    cmp     [r13].GCF_HYPOTHESIS_REC.object_id, edi
    jne     dc_next
    cmp     DWORD PTR [r13].GCF_HYPOTHESIS_REC.predicate_id, REL_CONTRADICTS
    jne     dc_next
    mov     DWORD PTR [r13].GCF_HYPOTHESIS_REC.epistemic_state, EPI_CONFLICTED
    inc     eax
dc_next:
    add     r13, SIZEOF GCF_HYPOTHESIS_REC
    dec     ecx
    jmp     dc_loop
GCF_LEAVE GCF_DetectContradiction

; GCF_ContradictionScore(pState, hypothesis_id) -> score
GCF_ENTER GCF_ContradictionScore
GCF_REC GCF_ContradictionScore, r13, esi, pHypothesisTable, hypothesis_count, GCF_HYPOTHESIS_REC
    xor     eax, eax
    mov     ecx, [r13].GCF_HYPOTHESIS_REC.epistemic_state
    cmp     ecx, EPI_REFUTED
    je      cx_full
    cmp     ecx, EPI_CONFLICTED
    jne     GCF_ContradictionScore_done
    mov     eax, CONF_MEDIUM
    jmp     GCF_ContradictionScore_done
cx_full:
    mov     eax, GCF_Q_FULL
GCF_LEAVE GCF_ContradictionScore

END
