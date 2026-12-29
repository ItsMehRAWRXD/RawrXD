INCLUDE rgie.inc
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC



__IMPL_rgie_confidence_compute EQU 1; ============================================================================== ; RGIE ??? Calibrated Uncertainty & Confidence Estimator (`rgie_confidence.asm`) ; Pure x64 MASM | Zero Deps | No CRT | Margin + Evidence Calibration (Q16.16) ; ==============================================================================  OPTION CASEMAP:NONE  PUBLIC rgie_confidence_compute  .const Q16_ONE                 EQU 65536 Q16_HALF                EQU 32768  .code  ; ------------------------------------------------------------------------------ ; rgie_confidence_compute(ECX = top1_q16, EDX = top2_q16, ;                         R8D = evidence_q16, R9D = verify_passed) ; Computes calibrated Q16.16 confidence in [0 .. 65536]: ;   - If verify_passed == 0 -> drops confidence by 75% (>> 2) ;   - Base confidence = clamp((top1 - top2) + (evidence >> 1), 0, 65536) ; Returns EAX = calibrated Q16.16 confidence ; ------------------------------------------------------------------------------ rgie_confidence_compute PROC FRAME     .endprolog     ; Margin = max(0, top1 - top2)     mov     eax, ecx     sub     eax, edx     jns     @@margin_ok     xor     eax, eax @@margin_ok:     ; Add half of signed evidence support     mov     r10d, r8d     sar     r10d, 1     add     eax, r10d     jns     @@clamp_hi     xor     eax, eax @@clamp_hi:     cmp     eax, Q16_ONE     jbe     @@chk_verify     mov     eax, Q16_ONE  @@chk_verify:     test    r9d, r9d     jnz     @@conf_done     shr     eax, 2                      ; Penalize unverified candidate by 75% @@conf_done:     ret rgie_confidence_compute ENDP  END
END
