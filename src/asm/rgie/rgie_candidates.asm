option casemap:none
.code
; RCX = uint32* candidate_ids, RDX = int32* scores, R8 = count
; Returns RAX = index of highest-scoring candidate (-1 if count == 0).
public rgie_select_top_candidate
rgie_select_top_candidate proc
test r8, r8
jz @@empty
xor rax, rax
mov r9d, dword ptr [rdx]
mov r10, 1
@@loop:
cmp r10, r8
jae @@done
mov r11d, dword ptr [rdx + r10*4]
cmp r11d, r9d
jle @@next
mov r9d, r11d
mov rax, r10
@@next:
inc r10
jmp @@loop
@@done:
ret
@@empty:
mov rax, -1
ret
rgie_select_top_candidate endp
end











