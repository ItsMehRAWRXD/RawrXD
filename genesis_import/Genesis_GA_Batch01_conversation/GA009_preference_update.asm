OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA009_preference_update
Genesis_GA009_preference_update PROC
movsxd rax,dword ptr [rcx]
movsxd rdx,edx
add rax,rdx
cmp rax,2147483647
jle lowcheck
mov eax,2147483647
jmp done
lowcheck: cmp rax,-2147483648
jge done
mov eax,80000000h
done: mov [rcx],eax
ret
Genesis_GA009_preference_update ENDP
END
