option casemap:none
.code
; RCX = uint32* rule_table (pairs of [antecedent, consequent]), RDX = rule_count, R8D = initial_facts
; Runs forward-chaining deductive closure until fixed point.
public rgie_deduce_closure
rgie_deduce_closure proc
mov eax, r8d                ; fact bitmask
@@pass:
mov r9d, eax                ; snapshot before pass
xor r10, r10
@@rule_loop:
cmp r10, rdx
jae @@check_fp
mov r11d, dword ptr [rcx + r10*8]       ; antecedent
mov r8d, eax
and r8d, r11d
cmp r8d, r11d
jne @@next_rule
or eax, dword ptr [rcx + r10*8 + 4]     ; union consequent
@@next_rule:
inc r10
jmp @@rule_loop
@@check_fp:
cmp eax, r9d
jne @@pass
ret
rgie_deduce_closure endp
end











