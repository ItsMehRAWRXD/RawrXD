OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA020_compose
Genesis_GA020_compose PROC
xor eax,eax
mov r9d,[rcx+8]
cmp r9d,[rdx]
jne L1
mov r9d,[rcx+4]
cmp r9d,[rdx+4]
jne L1
mov r10d,[rcx]
mov r11d,[rdx+8]
mov [r8],r10d
mov [r8+4],r9d
mov [r8+8],r11d
mov eax,1
L1: ret
Genesis_GA020_compose ENDP
END
