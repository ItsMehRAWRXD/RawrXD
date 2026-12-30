; ==============================================================================
; adapter.asm — Genesis Candidate Invocation Adapters (IC018)
; Architecture: Windows x64 MASM64, Zero-CRT
; Every adapter takes RCX = pCtx and forwards the remaining arguments to a
; candidate procedure from src/asm/genesis/candidates.
; ==============================================================================

INCLUDE genesis_g19.inc

OPTION CASEMAP:NONE

EXTERNDEF GB_Validate:PROC          ; (RCX=ptr, RDX=size) -> EAX=0 ok / 8 bad
EXTERNDEF G3_CandidateScore:PROC    ; (RCX=arr1, RDX=arr2, R8=count) -> RAX=matches
EXTERNDEF GB_RestoreBytes:PROC      ; (RCX=dst, RDX=src, R8=count) -> EAX=0
EXTERNDEF GreedHash:PROC            ; (RCX=bytes, RDX=len) -> RAX=FNV-1a hash
EXTERNDEF GreedEqual:PROC           ; (RCX=a, RDX=b, R8=len) -> EAX=1 equal

.CODE

; Genesis_CandidateValidate: RCX = pCtx, RDX = pBuffer, R8 = size
; -> EAX = GEN_OK, GEN_ERR_CORRUPT or GEN_ERR_ARGS
PUBLIC Genesis_CandidateValidate
Genesis_CandidateValidate PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    mov     eax, GEN_ERR_ARGS
    test    rcx, rcx
    jz      cv_done
    test    rdx, rdx
    jz      cv_done
    mov     rcx, rdx
    mov     rdx, r8
    call    GB_Validate
    test    eax, eax
    jz      cv_done
    mov     eax, GEN_ERR_CORRUPT
cv_done:
    add     rsp, 28h
    ret
Genesis_CandidateValidate ENDP

; Genesis_CandidateScore: RCX = pCtx, RDX = pArray1, R8 = pArray2, R9 = count
; -> RAX = number of matching QWORDs
PUBLIC Genesis_CandidateScore
Genesis_CandidateScore PROC
    xor     eax, eax
    test    rcx, rcx
    jz      cs_ret
    test    rdx, rdx
    jz      cs_ret
    test    r8, r8
    jz      cs_ret
    mov     rcx, rdx
    mov     rdx, r8
    mov     r8, r9
    jmp     G3_CandidateScore
cs_ret:
    ret
Genesis_CandidateScore ENDP

; Genesis_CandidateHash: RCX = pCtx, RDX = pBytes, R8 = count -> RAX = hash
PUBLIC Genesis_CandidateHash
Genesis_CandidateHash PROC
    xor     eax, eax
    test    rcx, rcx
    jz      ch_ret
    test    rdx, rdx
    jz      ch_ret
    mov     rcx, rdx
    mov     rdx, r8
    jmp     GreedHash
ch_ret:
    ret
Genesis_CandidateHash ENDP

; Genesis_CandidateEqual: RCX = pCtx, RDX = pA, R8 = pB, R9 = count -> EAX = 1/0
PUBLIC Genesis_CandidateEqual
Genesis_CandidateEqual PROC
    xor     eax, eax
    test    rcx, rcx
    jz      ce_ret
    test    rdx, rdx
    jz      ce_ret
    test    r8, r8
    jz      ce_ret
    mov     rcx, rdx
    mov     rdx, r8
    mov     r8, r9
    jmp     GreedEqual
ce_ret:
    ret
Genesis_CandidateEqual ENDP

; Genesis_CandidateRestore: RCX = pCtx, RDX = pDst, R8 = pSrc, R9 = count
; -> EAX = GEN_OK or GEN_ERR_ARGS
PUBLIC Genesis_CandidateRestore
Genesis_CandidateRestore PROC
    mov     eax, GEN_ERR_ARGS
    test    rcx, rcx
    jz      cr_ret
    test    rdx, rdx
    jz      cr_ret
    test    r8, r8
    jz      cr_ret
    mov     rcx, rdx
    mov     rdx, r8
    mov     r8, r9
    jmp     GB_RestoreBytes
cr_ret:
    ret
Genesis_CandidateRestore ENDP

END
