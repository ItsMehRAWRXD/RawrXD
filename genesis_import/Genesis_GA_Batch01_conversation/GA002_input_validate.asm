OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA002_input_validate
Genesis_GA002_input_validate PROC
xor eax,eax
test rdx,rdx
jz done
L1: mov r8b,[rcx]
cmp r8b,32
jae highcheck
cmp r8b,9
je next
cmp r8b,10
je next
cmp r8b,13
jne done
jmp next
highcheck: cmp r8b,126
ja done
next: inc rcx
dec rdx
jnz L1
mov eax,1
done: ret
Genesis_GA002_input_validate ENDP
END
