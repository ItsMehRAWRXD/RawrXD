option casemap:none
.code
; ECX = observed_symptom_mask, RDX = uint32* hypothesis_effects, R8 = count
; Finds index of best explanatory hypothesis maximizing popcnt(symptom & effect).
public rgie_abduce_best_hypothesis
rgie_abduce_best_hypothesis proc
mov rax, -1                 ; best index
xor r9d, r9d                ; best overlap score
xor r10, r10
@@loop:
cmp r10, r8
jae @@done
mov r11d, dword ptr [rdx + r10*4]
and r11d, ecx
popcnt r11d, r11d
cmp r11d, r9d
jbe @@next
mov r9d, r11d
mov rax, r10
@@next:
inc r10
jmp @@loop
@@done:
ret
rgie_abduce_best_hypothesis endp
end











