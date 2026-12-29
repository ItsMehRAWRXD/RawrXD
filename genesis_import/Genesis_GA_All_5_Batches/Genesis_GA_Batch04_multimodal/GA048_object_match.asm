OPTION CASEMAP:NONE
; RCX qword distances, RDX count; RAX index of minimum, -1 if empty.
.code
PUBLIC Genesis_GA048_object_match
Genesis_GA048_object_match PROC
mov rax,-1
test rdx,rdx
jz done
xor eax,eax
mov r8,[rcx]
mov r9,1
loop1: cmp r9,rdx
jae done
cmp [rcx+r9*8],r8
jae next1
mov r8,[rcx+r9*8]
mov rax,r9
next1: inc r9
jmp loop1
done: ret
Genesis_GA048_object_match ENDP
END
