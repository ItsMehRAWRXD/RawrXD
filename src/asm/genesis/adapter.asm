; ==============================================================================
; adapter.asm — Genesis Candidate Invocation Adapters (IC018)
; Architecture: Windows x64 MASM64, Zero-CRT, PROC FRAME
; Purpose: Wrap candidate plain-PROC procedures into production PROC FRAME
;          convention (RCX = pCtx, EAX = status) so they are reachable from
;          the Genesis dispatcher without modifying production genesis_main.asm.
;
; Candidate calling convention (plain PROC, leaf):
;   Args in RCX, RDX, R8, R9; return in EAX; no shadow space; no unwind.
; Production calling convention (PROC FRAME):
;   RCX = pCtx (GENESIS_CTX*), EAX = status; shadow space allocated;
;   nonvolatile registers preserved.
;
; Adapter pattern:
;   AdapterProc PROC FRAME
;     ; RCX = pCtx
;     ; Extract arguments from pCtx fields or additional registers
;     ; Call candidate with its native signature
;     ; Return EAX status
;   AdapterProc ENDP
; ==============================================================================

INCLUDE genesis_g19.inc

OPTION CASEMAP:NONE

.CODE

; ------------------------------------------------------------------------------
; EXTERN candidate symbols from genesis_candidates_clean.lib
; ------------------------------------------------------------------------------
EXTERNDEF GB_Validate:PROC          ; (RCX=ptr, RDX=size) -> EAX=0 ok / 8 bad
EXTERNDEF GB_Register:PROC          ; (RCX=array, RDX=index, R8=value) -> EAX
EXTERNDEF GB_Invoke:PROC            ; (RCX=fnptr, RDX=a1, R8=a2, R9=a3) -> tail
EXTERNDEF G3_CandidateScore:PROC    ; (RCX=arr1, RDX=arr2, R8=count) -> EAX=matches
EXTERNDEF GB_RestoreBytes:PROC      ; (RCX=dst, RDX=src, R8=count) -> EAX=0
EXTERNDEF GreedHash:PROC            ; (RCX=bytes, RDX=len) -> EAX=FNV-1a hash
EXTERNDEF GreedEqual:PROC           ; (RCX=a, RDX=b, R8=len) -> EAX=1 equal

; ------------------------------------------------------------------------------
; Genesis_CandidateValidate — Adapter for GB_Validate
;   RCX = pCtx, RDX = pBuffer, R8 = buffer_size
;   Validates a RAMF v4 header buffer via candidate GB_Validate.
;   Returns EAX = GEN_OK (0) or GEN_ERR_CORRUPT (8).
; ------------------------------------------------------------------------------
PUBLIC Genesis_CandidateValidate
Genesis_CandidateValidate PROC FRAME
    push    rbx
    .pushreg rbx
    .endprolog

    test    rcx, rcx
    jz      @@bad_args
    test    rdx, rdx
    jz      @@bad_args

    ; Candidate GB_Validate(RCX=ptr, RDX=size) — leaf, no shadow space needed
    mov     rbx, rcx                  ; preserve pCtx in RBX (nonvolatile)
    mov     rcx, rdx                  ; pBuffer -> RCX (GB_Validate arg 1)
    mov     rdx, r8                   ; buffer_size -> RDX (GB_Validate arg 2)
    call    GB_Validate               ; RAX = candidate status
    mov     rcx, rbx                  ; restore pCtx (not strictly needed, but clean)

    ; Map candidate status to Genesis status codes
    test    eax, eax
    jz      @@ok                      ; 0 = valid
    mov     eax, GEN_ERR_CORRUPT      ; nonzero = corrupt
    jmp     @@done

@@ok:
    xor     eax, eax                  ; GEN_OK

@@done:
    pop     rbx
    ret

@@bad_args:
    mov     eax, GEN_ERR_ARGS
    ret
Genesis_CandidateValidate ENDP

; ------------------------------------------------------------------------------
; Genesis_CandidateScore — Adapter for G3_CandidateScore
;   RCX = pCtx, RDX = pArray1, R8 = pArray2, (stack) = count
;   Compares two QWORD arrays element-wise, returns match count in EAX.
; ------------------------------------------------------------------------------
PUBLIC Genesis_CandidateScore
Genesis_CandidateScore PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    test    rcx, rcx
    jz      @@bad_args
    test    rdx, rdx
    jz      @@bad_args
    test    r8, r8
    jz      @@bad_args

    ; count is passed on the stack at [rsp + 20h] (first shadow slot after alloc)
    ; Actually for PROC FRAME, the 5th+ args go on stack. We only have 3 regs.
    ; Let's use R9 for count instead — caller passes count in R9.
    ; But this proc signature says (stack) = count. Let's fix: use R9.

    ; Re-read: signature is (RCX=pCtx, RDX=arr1, R8=arr2, R9=count)
    ; G3_CandidateScore(RCX=arr1, RDX=arr2, R8=count)
    mov     rbx, rcx                  ; preserve pCtx
    mov     rcx, rdx                  ; arr1 -> RCX
    mov     rdx, r8                   ; arr2 -> RDX
    mov     r8, r9                    ; count -> R8
    call    G3_CandidateScore         ; EAX = match count
    mov     rcx, rbx                  ; restore pCtx

    ; Return match count directly (EAX already has it)
    add     rsp, 20h
    pop     rsi
    pop     rbx
    ret

@@bad_args:
    xor     eax, eax
    add     rsp, 20h
    pop     rsi
    pop     rbx
    ret
Genesis_CandidateScore ENDP

; ------------------------------------------------------------------------------
; Genesis_CandidateHash — Adapter for GreedHash
;   RCX = pCtx, RDX = pBytes, R8 = byte_count
;   Computes FNV-1a 64-bit hash, returns in EAX (low 32 bits) / RAX (full 64).
; ------------------------------------------------------------------------------
PUBLIC Genesis_CandidateHash
Genesis_CandidateHash PROC FRAME
    .endprolog

    test    rcx, rcx
    jz      @@bad_args
    test    rdx, rdx
    jz      @@bad_args

    ; GreedHash(RCX=bytes, RDX=len) — leaf
    mov     rcx, rdx                  ; bytes -> RCX
    mov     rdx, r8                   ; len -> RDX
    call    GreedHash                 ; RAX = hash (full 64-bit)
    ret

@@bad_args:
    xor     eax, eax
    ret
Genesis_CandidateHash ENDP

; ------------------------------------------------------------------------------
; Genesis_CandidateEqual — Adapter for GreedEqual
;   RCX = pCtx, RDX = pA, R8 = pB, R9 = byte_count
;   Returns EAX = 1 if equal, 0 otherwise.
; ------------------------------------------------------------------------------
PUBLIC Genesis_CandidateEqual
Genesis_CandidateEqual PROC FRAME
    .endprolog

    test    rcx, rcx
    jz      @@bad_args
    test    rdx, rdx
    jz      @@bad_args
    test    r8, r8
    jz      @@bad_args

    ; GreedEqual(RCX=a, RDX=b, R8=len) — leaf
    mov     rcx, rdx                  ; a -> RCX
    mov     rdx, r8                   ; b -> RDX
    mov     r8, r9                    ; len -> R8
    call    GreedEqual                ; EAX = 1/0
    ret

@@bad_args:
    xor     eax, eax
    ret
Genesis_CandidateEqual ENDP

; ------------------------------------------------------------------------------
; Genesis_CandidateRestore — Adapter for GB_RestoreBytes
;   RCX = pCtx, RDX = pDst, R8 = pSrc, (stack) = count
;   Copies count bytes from src to dst. Returns EAX = 0.
; ------------------------------------------------------------------------------
PUBLIC Genesis_CandidateRestore
Genesis_CandidateRestore PROC FRAME
    push    rbx
    .pushreg rbx
    .endprolog

    test    rcx, rcx
    jz      @@bad_args
    test    rdx, rdx
    jz      @@bad_args
    test    r8, r8
    jz      @@bad_args

    ; count in R9
    test    r9, r9
    jz      @@ok_zero                 ; zero bytes is OK

    ; GB_RestoreBytes(RCX=dst, RDX=src, R8=count) — leaf
    mov     rbx, rcx                  ; preserve pCtx
    mov     rcx, rdx                  ; dst -> RCX
    mov     rdx, r8                   ; src -> RDX
    mov     r8, r9                    ; count -> R8
    call    GB_RestoreBytes           ; EAX = 0
    mov     rcx, rbx                  ; restore pCtx

@@ok_zero:
    xor     eax, eax
    pop     rbx
    ret

@@bad_args:
    mov     eax, GEN_ERR_ARGS
    pop     rbx
    ret
Genesis_CandidateRestore ENDP

END
