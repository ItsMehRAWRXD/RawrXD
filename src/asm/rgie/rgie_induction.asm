option casemap:none
.code
; RCX = uint32* observations, RDX = count
; Induces invariant bitmask shared across all positive observations (bitwise AND).
public rgie_induce_invariant_mask
rgie_induce_invariant_mask proc
test rdx, rdx
jz @@empty
mov eax, dword ptr [rcx]
mov r8, 1
@@loop:
cmp r8, rdx
jae @@done
and eax, dword ptr [rcx + r8*4]
inc r8
jmp @@loop
@@done:
ret
@@empty:
xor eax, eax
ret
rgie_induce_invariant_mask endp
end











