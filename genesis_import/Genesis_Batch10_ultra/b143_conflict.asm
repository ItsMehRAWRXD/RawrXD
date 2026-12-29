OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B143_conflict
Genesis_B143_conflict PROC
xor eax,eax
scan:
cmp rax,r8
jae same
mov r9,[rcx+rax*8]
cmp r9,[rdx+rax*8]
jne done
inc rax
jmp scan
same:
mov rax,-1
done:
ret
Genesis_B143_conflict ENDP
END
