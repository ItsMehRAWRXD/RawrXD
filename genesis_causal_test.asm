option casemap:none

EXTERN gn_causal:PROC
EXTERN ExitProcess:PROC

PUBLIC start

.data

; Causal model: Rain(0) -> Wet(1)
; P(Rain=1) = 0.25
; P(Wet=1 | Rain=0) = 0.10
; P(Wet=1 | Rain=1) = 0.90

causal_model LABEL BYTE

dd 2            ; variable_count
dd 2            ; evidence_mask: Wet (bit 1)
dd 2            ; evidence_value: Wet=true

dd 0            ; intervention_mask
dd 0            ; intervention_value

dd 1            ; query_mask: Rain (bit 0)
dd 1            ; query_value: true

dd 0, 1, 6 dup(0)   ; parent_masks: Rain=0 parents, Wet=1 has Rain

REAL4 0.25      ; P(Rain=1) = 0.25
REAL4 255 dup(0.0)

REAL4 0.10, 0.90   ; P(Wet=1|Rain=0)=0.10, P(Wet=1|Rain=1)=0.90
REAL4 254 dup(0.0)

REAL4 1536 dup(0.0) ; remaining tables zeroed

expected_obs REAL4 0.75
expected_int REAL4 0.25
tolerance REAL4 0.00001

ALIGN 16

abs_mask dq 7FFFFFFFFFFFFFFFh
        dq 7FFFFFFFFFFFFFFFh

.data?

result REAL4 ?

.code

start PROC
    sub rsp, 38h

    ; ========================================================
    ; Test 1: P(Rain | Wet=true) = 0.75
    ; ========================================================

    lea rcx, causal_model
    call gn_causal

    movss result, xmm0

    ; |result - 0.75| < tolerance
    movss xmm0, result
    subss xmm0, expected_obs
    andps xmm0, XMMWORD PTR abs_mask
    ucomiss xmm0, tolerance
    ja fail_t1

    ; ========================================================
    ; Test 2: P(Rain | do(Wet=true)) = 0.25
    ; (Intervention breaks the causal link)
    ; ========================================================

    mov dword ptr [causal_model+4], 0   ; evidence_mask = 0
    mov dword ptr [causal_model+8], 0   ; evidence_value = 0

    mov dword ptr [causal_model+12], 2  ; intervention_mask = Wet
    mov dword ptr [causal_model+16], 2  ; intervention_value = Wet=true

    lea rcx, causal_model
    call gn_causal

    ; xmm0 = result
    subss xmm0, expected_int
    andps xmm0, XMMWORD PTR abs_mask
    ucomiss xmm0, tolerance
    ja fail_t2

    xor ecx, ecx
    jmp done

fail_t1:
    mov ecx, 1
    jmp done

fail_t2:
    mov ecx, 2

done:
    call ExitProcess

start ENDP

END
