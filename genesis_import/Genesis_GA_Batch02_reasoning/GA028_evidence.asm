OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA028_evidence
Genesis_GA028_evidence PROC
xor eax,eax
L1: test rdx,rdx
jz L2
cmp [rcx],r8d
jne L3
inc rax
L3: add rcx,4
dec rdx
jmp L1
L2: ret
Genesis_GA028_evidence ENDP
END
