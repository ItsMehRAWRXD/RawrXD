; gcf_gap.asm - DS005 knowledge gaps
; Pure x64 MASM | Zero-CRT | Kernel32 only

INCLUDE genesis_gcf.inc
OPTION CASEMAP:NONE

EXTERNDEF GenesisTraverseNeighbors:PROC

.CODE

; GCF_IdentifyGap(pState, subject_id, predicate_id) -> gap_id
GCF_ENTER GCF_IdentifyGap
GCF_CORE GCF_IdentifyGap, rcx
    mov     r14d, [rbx].GCF_STATE.gap_count
    cmp     r14d, GCF_CAP_GAPS
    jae     GCF_IdentifyGap_fail
    cmp     esi, 1024
    jae     GCF_IdentifyGap_fail
    mov     edx, esi
    lea     r8, [rsp + GCF_SCRATCH]
    mov     r9d, 8
    call    GenesisTraverseNeighbors
    imul    eax, eax, 2000h
    mov     ecx, GCF_Q_FULL
    sub     ecx, eax
    jae     ig_store
    xor     ecx, ecx
ig_store:
    imul    r13, r14, SIZEOF GCF_GAP_REC
    add     r13, [rbx].GCF_STATE.pGapTable
    mov     [r13].GCF_GAP_REC.gap_id, r14d
    mov     [r13].GCF_GAP_REC.subject_id, esi
    mov     [r13].GCF_GAP_REC.predicate_id, edi
    mov     DWORD PTR [r13].GCF_GAP_REC.object_id, -1
    mov     WORD PTR [r13].GCF_GAP_REC.gap_score_q16, cx
    mov     WORD PTR [r13].GCF_GAP_REC.curiosity_weight, cx
    mov     QWORD PTR [r13].GCF_GAP_REC.resolved_gen, 0
    inc     DWORD PTR [rbx].GCF_STATE.gap_count
    mov     eax, r14d
GCF_LEAVE GCF_IdentifyGap

; GCF_GapScore(pState, gap_id) -> gap_score_q16
GCF_ENTER GCF_GapScore
GCF_REC GCF_GapScore, r13, esi, pGapTable, gap_count, GCF_GAP_REC
    movzx   eax, WORD PTR [r13].GCF_GAP_REC.gap_score_q16
GCF_LEAVE GCF_GapScore

END
