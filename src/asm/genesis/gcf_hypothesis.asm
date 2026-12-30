; gcf_hypothesis.asm - DS014/DS015 hypotheses
; Pure x64 MASM | Zero-CRT | Kernel32 only

INCLUDE genesis_gcf.inc
OPTION CASEMAP:NONE

EXTERNDEF GenesisTraverseNeighbors:PROC

.CODE

; GCF_GenerateHypothesis(pState, subject, predicate, object) -> hypothesis_id
GCF_ENTER GCF_GenerateHypothesis
mov     r14d, [rbx].GCF_STATE.hypothesis_count
    cmp     r14d, GCF_CAP_HYPOTHESES
    jae     GCF_GenerateHypothesis_fail
    cmp     esi, 1024
    jae     GCF_GenerateHypothesis_fail
    cmp     r12d, 1024
    jae     GCF_GenerateHypothesis_fail
    imul    r13, r14, SIZEOF GCF_HYPOTHESIS_REC
    add     r13, [rbx].GCF_STATE.pHypothesisTable
    mov     [r13].GCF_HYPOTHESIS_REC.hypothesis_id, r14d
    mov     [r13].GCF_HYPOTHESIS_REC.subject_id, esi
    mov     [r13].GCF_HYPOTHESIS_REC.predicate_id, edi
    mov     [r13].GCF_HYPOTHESIS_REC.object_id, r12d
    mov     DWORD PTR [r13].GCF_HYPOTHESIS_REC.epistemic_state, EPI_HYPOTHESIS
    mov     DWORD PTR [r13].GCF_HYPOTHESIS_REC.evidence_flags, EVID_INFERRED
    mov     DWORD PTR [r13].GCF_HYPOTHESIS_REC.confidence_q16, CONF_LOW
    mov     DWORD PTR [r13].GCF_HYPOTHESIS_REC.verification_passes, 0
    mov     rax, [rbx].GCF_STATE.generation
    mov     [r13].GCF_HYPOTHESIS_REC.generation, rax
    inc     DWORD PTR [rbx].GCF_STATE.hypothesis_count
    mov     eax, r14d
GCF_LEAVE GCF_GenerateHypothesis

; GCF_VerifyHypothesis(pState, hypothesis_id) -> verification passes
GCF_ENTER GCF_VerifyHypothesis
GCF_REC GCF_VerifyHypothesis, r13, esi, pHypothesisTable, hypothesis_count, GCF_HYPOTHESIS_REC
    GCF_CORE GCF_VerifyHypothesis, rcx
    mov     edx, [r13].GCF_HYPOTHESIS_REC.subject_id
    lea     r8, [rsp + GCF_SCRATCH]
    mov     r9d, 16
    call    GenesisTraverseNeighbors
    mov     edx, [r13].GCF_HYPOTHESIS_REC.object_id
    xor     ecx, ecx
vh_loop:
    cmp     ecx, eax
    jae     vh_ret
    cmp     DWORD PTR [rsp + GCF_SCRATCH + rcx*8], edx
    je      vh_hit
    inc     ecx
    jmp     vh_loop
vh_hit:
    inc     DWORD PTR [r13].GCF_HYPOTHESIS_REC.verification_passes
    or      DWORD PTR [r13].GCF_HYPOTHESIS_REC.evidence_flags, EVID_OBSERVED
    mov     DWORD PTR [r13].GCF_HYPOTHESIS_REC.epistemic_state, EPI_SUPPORTED
    cmp     DWORD PTR [r13].GCF_HYPOTHESIS_REC.verification_passes, 2
    jb      vh_ret
    mov     DWORD PTR [r13].GCF_HYPOTHESIS_REC.epistemic_state, EPI_VERIFIED
vh_ret:
    mov     eax, [r13].GCF_HYPOTHESIS_REC.verification_passes
GCF_LEAVE GCF_VerifyHypothesis

END
