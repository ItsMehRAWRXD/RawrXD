OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA017_extract_triple
Genesis_GA017_extract_triple PROC
xor eax,eax
mov r8d,[rcx]
mov r9d,[rcx+4]
mov r10d,[rcx+8]
test r8d,r8d
jz L1
test r9d,r9d
jz L1
test r10d,r10d
jz L1
mov [rdx],r8d
mov [rdx+4],r9d
mov [rdx+8],r10d
mov eax,1
L1: ret
Genesis_GA017_extract_triple ENDP
END
