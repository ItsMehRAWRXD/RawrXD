OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA013_ascii_case
Genesis_GA013_ascii_case PROC
xor eax,eax
L1: test rdx,rdx
jz done
mov r9b,[rcx]
test r8d,r8d
jz lower
cmp r9b,97
jb next
cmp r9b,122
ja next
sub r9b,32
jmp store
lower: cmp r9b,65
jb next
cmp r9b,90
ja next
add r9b,32
store: mov [rcx],r9b
inc rax
next: inc rcx
dec rdx
jmp L1
done: ret
Genesis_GA013_ascii_case ENDP
END
