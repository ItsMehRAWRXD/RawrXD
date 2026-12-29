option casemap:none
.code
; ECX = state_mask, EDX = required_mask, R8D = forbidden_mask
; Returns EAX = 1 iff all required bits set and zero forbidden bits set.
public rgie_check_constraints
rgie_check_constraints proc
mov eax, ecx
and eax, edx
cmp eax, edx
jne @@violated
test ecx, r8d
jnz @@violated
mov eax, 1
ret
@@violated:
xor eax, eax
ret
rgie_check_constraints endp
end











