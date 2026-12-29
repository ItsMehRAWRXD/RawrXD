OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA029_contradiction
Genesis_GA029_contradiction PROC
xor eax,eax
mov r8d,[rcx]
cmp r8d,[rdx]
jne L1
mov r8d,[rcx+4]
cmp r8d,[rdx+4]
jne L1
mov r8d,[rcx+8]
cmp r8d,[rdx+8]
setne al
L1: ret
Genesis_GA029_contradiction ENDP
END
