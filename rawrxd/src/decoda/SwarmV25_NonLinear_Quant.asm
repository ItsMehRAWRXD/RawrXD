; Decoda precision-on-demand compatibility shim for Windows x64 MASM.
; This intentionally does NOT guess the old missing routine's undocumented ABI.
; Wire call sites to the documented C ABI in decoda_c_api.h:
;
;   RCX = DecodaPrecisionRequest*
;   RDX = DecodaPrecisionPlan*
;   RAX = 1 success / 0 invalid
;
; Then this symbol can satisfy the historical public export.

OPTION CASEMAP:NONE

EXTERN Decoda_SelectPrecision:PROC
PUBLIC SwarmV25_NonLinear_Quant

.code

SwarmV25_NonLinear_Quant PROC
    jmp Decoda_SelectPrecision
SwarmV25_NonLinear_Quant ENDP

END
