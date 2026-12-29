option casemap:none
.code
; ECX = semantic_score, EDX = contradiction_mask, R8D = grammar_valid (0 or 1)
; Computes calibrated confidence (0..10000); forces 0 if contradiction or invalid grammar.
public rgie_calibrate_confidence
rgie_calibrate_confidence proc
test edx, edx
jnz @@zero
test r8d, r8d
jz @@zero
mov eax, ecx
and eax, 3FFFh
cmp eax, 10000
jbe @@done
mov eax, 10000
@@done:
ret
@@zero:
xor eax, eax
ret
rgie_calibrate_confidence endp
end











