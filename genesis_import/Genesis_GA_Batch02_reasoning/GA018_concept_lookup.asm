OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA018_concept_lookup
Genesis_GA018_concept_lookup PROC
xor eax,eax
L1: cmp rax,rdx
jae L2
cmp [rcx+rax*8],r8
je L3
inc rax
jmp L1
L2: mov rax,-1
L3: ret
Genesis_GA018_concept_lookup ENDP
END
