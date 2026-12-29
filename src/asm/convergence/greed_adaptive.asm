; ============================================================================
; greed_adaptive.asm — Hardware-adaptive streaming and residency scoring
; Windows x64 MASM, zero CRT
; ============================================================================
OPTION CASEMAP:NONE

PUBLIC gr_adaptive_chunk
PUBLIC gr_stream_cost
PUBLIC gr_residency_score

.code

; ---------------------------------------------------------------------------
; gr_adaptive_chunk — aligned double-buffered chunk size
; RCX = available bytes, RDX = reserve bytes, R8 = backend overhead bytes
; R9 = processing granularity
; RAX = usable chunk bytes (aligned to granularity)
; ---------------------------------------------------------------------------

gr_adaptive_chunk PROC

    test    r9, r9
    jz      gac_fail

    mov     rax, rcx

    sub     rax, rdx
    jc        gac_fail

    sub     rax, r8
    jc        gac_fail

    shr     rax, 1                    ; reserve half for double buffering

    xor     edx, edx

    div     r9

    mul     r9                        ; round down to granularity

    ret

gac_fail:

    xor     eax, eax
    ret

gr_adaptive_chunk ENDP

; ---------------------------------------------------------------------------
; gr_stream_cost — estimated read time in microseconds
; RCX = source bytes, RDX = bandwidth bytes/sec
; RAX = microseconds, or -1 if unavailable/overflow
; ---------------------------------------------------------------------------

gr_stream_cost PROC

    test    rdx, rdx
    jz        gsc_unavailable

    mov     r8, rdx

    mov     rax, rcx
    mov     ecx, 1000000

    mul       rcx

    cmp     rdx, r8
    jae       gsc_unavailable

    div       r8

    test    rdx, rdx
    jz        gsc_done

    add       rax, 1
    jc        gsc_unavailable

gsc_done:

    ret

gsc_unavailable:

    mov     rax, -1
    ret

gr_stream_cost ENDP

; ---------------------------------------------------------------------------
; gr_residency_score — frequency * latency / resident bytes
; RCX = frequency, RDX = latency, R8 = resident bytes
; RAX = score, saturating at -1
; ---------------------------------------------------------------------------

gr_residency_score PROC

    test    r8, r8
    jz        grs_zero

    mov     rax, rcx
    mul       rdx

    cmp     rdx, r8
    jae       grs_saturate

    div       r8

    ret

grs_saturate:

    mov       rax, -1
    ret

grs_zero:

    xor       eax, eax
    ret

gr_residency_score ENDP

END
