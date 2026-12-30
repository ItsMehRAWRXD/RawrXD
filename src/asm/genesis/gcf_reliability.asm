; gcf_reliability.asm - DS010 source reliability
; Pure x64 MASM | Zero-CRT | Kernel32 only

INCLUDE genesis_gcf.inc
OPTION CASEMAP:NONE


.CODE

; GCF_ReliabilityScore(pState, source_id) -> reliability_q16
GCF_ENTER GCF_ReliabilityScore
GCF_REC GCF_ReliabilityScore, r13, esi, pSrcTable, source_count, GCF_SRC_REC
    movzx   eax, WORD PTR [r13].GCF_SRC_REC.reliability_q16
GCF_LEAVE GCF_ReliabilityScore

; GCF_SourceWeight(pState, source_id) -> reliability scaled by novelty
GCF_ENTER GCF_SourceWeight
GCF_REC GCF_SourceWeight, r13, esi, pSrcTable, source_count, GCF_SRC_REC
    movzx   eax, WORD PTR [r13].GCF_SRC_REC.reliability_q16
    mov     ecx, [r13].GCF_SRC_REC.novelty_score
    shr     ecx, 1
    add     ecx, 8000h
    imul    eax, ecx
    shr     eax, 16
GCF_LEAVE GCF_SourceWeight

END
