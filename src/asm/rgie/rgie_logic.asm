option casemap:none
.code
; ECX = premise_mask, EDX = rule_antecedent_mask, R8D = rule_consequent_mask
; Fires modus ponens: if (premise_mask & antecedent) == antecedent -> returns consequent else 0.
public rgie_logic_modus_ponens
rgie_logic_modus_ponens proc
mov eax, ecx
and eax, edx
cmp eax, edx
jne @@no_fire
mov eax, r8d
ret
@@no_fire:
xor eax, eax
ret
rgie_logic_modus_ponens endp
end











