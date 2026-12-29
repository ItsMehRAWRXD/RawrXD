OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B140_utility
Genesis_B140_utility PROC
test edx,edx
jz bad
mov r8d,edx
mov eax,ecx
shl rax,16
xor edx,edx
div r8
ret
bad:
mov rax,-1
ret
Genesis_B140_utility ENDP
END
