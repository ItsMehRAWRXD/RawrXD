option casemap:none
.code
; ECX = numerator_hits, EDX = denominator_trials
; Returns EAX = calibrated probability in basis points (0..10000).
public rgie_prob_basis_points
rgie_prob_basis_points proc
test edx, edx
jz @@zero
mov eax, ecx
imul eax, eax, 10000
xor ecx, ecx
mov r8d, edx
xor edx, edx
div r8d
cmp eax, 10000
jbe @@done
mov eax, 10000
@@done:
ret
@@zero:
xor eax, eax
ret
rgie_prob_basis_points endp
end











