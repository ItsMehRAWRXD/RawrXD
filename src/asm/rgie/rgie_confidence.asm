option casemap:none
.code
; C ABI: int32_t rgie_calibrate_confidence(int32_t semantic_score, int32_t contradiction_mask, int32_t grammar_valid)
; ECX = semantic_score, EDX = contradiction_mask, R8D = grammar_valid (0 or 1)
; Computes calibrated confidence in the documented range 0..10000 (basis points): the score is clamped
; (signed: negative -> 0, above 10000 -> 10000); forced to 0 if any contradiction bit is set or grammar is invalid.
; (The old body masked the score with 3FFFh before clamping, so 20000 became 3616 instead of 10000.)
public rgie_calibrate_confidence
rgie_calibrate_confidence proc
test edx, edx
jnz @@zero
test r8d, r8d
jz @@zero
mov eax, ecx
test eax, eax
js @@zero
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
